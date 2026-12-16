package com.sap.cloud.security.token.validation.validators;

import com.sap.cloud.security.config.OAuth2ServiceConfiguration;
import com.sap.cloud.security.config.ServiceConstants;
import com.sap.cloud.security.token.Token;
import com.sap.cloud.security.token.validation.XsuaaJkuFactory;
import com.sap.cloud.security.xsuaa.client.OAuth2ServiceException;
import com.sap.cloud.security.xsuaa.http.HttpHeaders;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.sap.cloud.security.config.ServiceConstants.XSUAA.UAA_DOMAIN;
import static com.sap.cloud.security.token.validation.validators.JsonWebKeyConstants.KEY_ID_VALUE_LEGACY;
import static com.sap.cloud.security.token.validation.validators.JsonWebKeyConstants.KID_PARAMETER_NAME;

/**
 * Jwt Signature validator for Access tokens issued by Xsuaa service
 */
class XsuaaJwtSignatureValidator extends JwtSignatureValidator {
	public static final Logger LOGGER = LoggerFactory.getLogger(XsuaaJwtSignatureValidator.class);

	/*
	 * Provides backward-compatibility for test credentials in consumer applications
	 * where 'localhost' without a port is configured as uaadomain. Providers are
	 * only consulted when uaadomain targets localhost or 127.0.0.1 without a port,
	 * and the returned JKU must itself be a strict localhost URL. Implementations of
	 * this interface absolutely MUST NOT be supplied outside test scope and MUST NOT
	 * be used for any other purpose to preserve application security.
	 */
	final List<XsuaaJkuFactory> jkuFactories;
	private final AtomicBoolean loggedJkuFactoryDecision = new AtomicBoolean();

	XsuaaJwtSignatureValidator(OAuth2ServiceConfiguration configuration, OAuth2TokenKeyServiceWithCache tokenKeyService,
			OidcConfigurationServiceWithCache oidcConfigurationService) {
		super(configuration, tokenKeyService, oidcConfigurationService);
		this.jkuFactories = loadJkuFactories();
	}

	private static List<XsuaaJkuFactory> loadJkuFactories() {
		List<XsuaaJkuFactory> factories = new ArrayList<>();
		try {
			ServiceLoader.load(XsuaaJkuFactory.class).forEach(factories::add);
			LOGGER.debug("loaded XsuaaJkuFactory service providers: {}", factories);
		} catch (Exception | ServiceConfigurationError e) {
			LOGGER.warn("Unexpected failure while loading XsuaaJkuFactory service providers: {}", e.getMessage());
		}
		return Collections.unmodifiableList(factories);
	}

	@Override
	protected PublicKey getPublicKey(Token token, JwtSignatureAlgorithm algorithm)
			throws OAuth2ServiceException, InvalidKeySpecException, NoSuchAlgorithmException {
		if (!configuration.isLegacyMode() && token.getHeaderParameterAsString(KID_PARAMETER_NAME) == null) {
			throw new IllegalArgumentException(
					"Token does not contain the mandatory " + KID_PARAMETER_NAME + " header.");
		}

		PublicKey key = null;

		try {
			key = fetchPublicKey(token, algorithm);
		} catch (OAuth2ServiceException | InvalidKeySpecException | NoSuchAlgorithmException
				| IllegalArgumentException e) {
			if (!configuration.isLegacyMode()) {
				LOGGER.error("Error fetching public key from XSUAA service: {}", e.getMessage());
				// The JWKS was retrieved but does not contain the key: never fall back to the static key.
				if (e instanceof JwksKeyNotFoundException) {
					throw e;
				}
			}
			if (!configuration.hasProperty(ServiceConstants.XSUAA.VERIFICATION_KEY)) {
				throw e;
			}
			if (!configuration.isLegacyMode()) {
				LOGGER.warn("Falling back to {} property of service credentials for token signature validation.",
						ServiceConstants.XSUAA.VERIFICATION_KEY);
			}

			String fallbackKey = configuration.getProperty(ServiceConstants.XSUAA.VERIFICATION_KEY);
			try {
				key = new KeyMaterial.Pem(fallbackKey).toPublicKey(JwtSignatureAlgorithm.RS256);
			} catch (NoSuchAlgorithmException | InvalidKeySpecException ex) {
				IllegalArgumentException illegalArgEx = new IllegalArgumentException(
						"Fallback validation key supplied via " + ServiceConstants.XSUAA.VERIFICATION_KEY
								+ " property in service credentials could not be used: " + ex.getMessage());
				if (e instanceof OAuth2ServiceException) {
					e.addSuppressed(illegalArgEx);
					throw e;
				}
				throw illegalArgEx;
			}
		}

		return key;
	}

	private PublicKey fetchPublicKey(Token token, JwtSignatureAlgorithm algorithm)
			throws OAuth2ServiceException, InvalidKeySpecException, NoSuchAlgorithmException {
		String keyId = configuration.isLegacyMode() ? KEY_ID_VALUE_LEGACY
				: token.getHeaderParameterAsString(KID_PARAMETER_NAME);

		String zidQueryParam = composeZidQueryParameter(token);
		String jwksUri = resolveJwksUri(token, zidQueryParam);

		URI uri = URI.create(jwksUri);
		uri = uri.isAbsolute() ? uri : URI.create("https://" + jwksUri);
		String appTid = token.getAppTid();
		Map<String, String> params = (appTid != null)
			? Collections.singletonMap(HttpHeaders.X_ZID, appTid)
			: Collections.emptyMap();
		return tokenKeyService.getPublicKey(new OAuth2TokenKeyServiceWithCache.KeyParameters(algorithm, keyId, uri),
				params);
	}

	private String resolveJwksUri(Token token, String zidQueryParam) {
		if (configuration.isLegacyMode()) {
			return configuration.getUrl() + "/token_keys";
		}
		String uaaDomain = configuration.getProperty(UAA_DOMAIN);
		if (!jkuFactories.isEmpty()) {
			if (isLocalhostDomainWithoutPort(uaaDomain)) {
				if (loggedJkuFactoryDecision.compareAndSet(false, true)) {
					LOGGER.debug(
							"Using XsuaaJkuFactory {} on uaadomain '{}' for backward-compatibility with java-security-test.",
							jkuFactories.get(0).getClass().getName(), uaaDomain);
				}
				String jwksUri = jkuFactories.get(0).create(token.getTokenValue());
				if (!isLocalhostUrl(jwksUri)) {
					throw new IllegalArgumentException("JKU is not trusted because it does not target localhost.");
				}
				return jwksUri;
			}
			if (!isLocalhostDomainOrUrl(uaaDomain) && loggedJkuFactoryDecision.compareAndSet(false, true)) {
				LOGGER.warn(
						"Ignoring XsuaaJkuFactory service provider(s) because configured uaadomain does not target localhost. "
								+ "Ensure test dependencies such as java-security-test are not on the production runtime classpath.");
			}
		}
		if (uaaDomain == null || uaaDomain.isBlank()) {
			throw new IllegalArgumentException(
					"XSUAA service configuration does not provide mandatory " + UAA_DOMAIN + " property.");
		}
		return uaaDomain + "/token_keys" + zidQueryParam;
	}

	static boolean isLocalhostDomainWithoutPort(String uaaDomain) {
		if (uaaDomain == null || uaaDomain.isBlank()) {
			return false;
		}
		String candidate = hasHttpScheme(uaaDomain) ? uaaDomain : "http://" + uaaDomain;
		URI uri = parseLocalhostUri(candidate);
		return uri != null
				&& uri.getPort() == -1
				&& (uri.getRawPath() == null || uri.getRawPath().isEmpty())
				&& uri.getRawQuery() == null;
	}

	static boolean isLocalhostUrl(String value) {
		return value != null && hasHttpScheme(value) && parseLocalhostUri(value) != null;
	}

	private static boolean isLocalhostDomainOrUrl(String uaaDomain) {
		if (uaaDomain == null || uaaDomain.isBlank()) {
			return false;
		}
		String candidate = hasHttpScheme(uaaDomain) ? uaaDomain : "http://" + uaaDomain;
		return parseLocalhostUri(candidate) != null;
	}

	private static boolean hasHttpScheme(String value) {
		return value.regionMatches(true, 0, "http://", 0, 7)
				|| value.regionMatches(true, 0, "https://", 0, 8);
	}

	private static URI parseLocalhostUri(String value) {
		try {
			URI uri = URI.create(value);
			if (("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
					&& uri.getRawUserInfo() == null
					&& uri.getRawFragment() == null
					&& ("localhost".equalsIgnoreCase(uri.getHost()) || "127.0.0.1".equals(uri.getHost()))) {
				return uri;
			}
		} catch (IllegalArgumentException e) {
			// invalid URI
		}
		return null;
	}

	private String composeZidQueryParameter(Token token) {
		String zid = token.getAppTid();
		if (zid != null && !zid.isBlank()) {
			return "?zid=" + zid;
		}
		return "";
	}
}
