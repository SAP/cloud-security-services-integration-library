/**
 * SPDX-FileCopyrightText: 2018-2023 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.xsuaa.token.authentication;

import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.sap.cloud.security.config.ServiceConstants;
import com.sap.cloud.security.token.ProviderNotFoundException;
import com.sap.cloud.security.token.validation.XsuaaJkuFactory;
import com.sap.cloud.security.xsuaa.XsuaaServiceConfiguration;
import com.sap.cloud.security.xsuaa.token.TokenClaims;
import org.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder.JwkSetUriJwtDecoderBuilder;
import org.springframework.util.Assert;
import org.springframework.web.client.RestOperations;

import javax.annotation.Nullable;
import java.net.URI;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.sap.cloud.security.xsuaa.token.TokenClaims.CLAIM_JKU;
import static com.sap.cloud.security.xsuaa.token.TokenClaims.CLAIM_KID;
import static org.springframework.util.StringUtils.hasText;

public class XsuaaJwtDecoder implements JwtDecoder {
	/*
	 * Provides backward-compatibility for test credentials in consumer applications
	 * where 'localhost' without a port is configured as uaadomain. Providers are
	 * only consulted when uaadomain targets localhost or 127.0.0.1 without a port,
	 * and the returned JKU must itself be a strict localhost URL. Implementations of
	 * this interface absolutely MUST NOT be supplied outside test scope and MUST NOT
	 * be used for any other purpose to preserve application security.
	 */
	final List<XsuaaJkuFactory> jkuFactories = loadJkuFactories();
	private final AtomicBoolean loggedJkuFactoryDecision = new AtomicBoolean();

	private static List<XsuaaJkuFactory> loadJkuFactories() {
		List<XsuaaJkuFactory> factories = new ArrayList<>();
		try {
			ServiceLoader.load(XsuaaJkuFactory.class).forEach(factories::add);
			logger.debug("loaded XsuaaJkuFactory service providers: {}", factories);
		} catch (Exception | ServiceConfigurationError e) {
			logger.warn("Unexpected failure while loading XsuaaJkuFactory service providers: {}", e.getMessage());
		}
		return Collections.unmodifiableList(factories);
	}

	private static final Logger logger = LoggerFactory.getLogger(XsuaaJwtDecoder.class);
	private final XsuaaServiceConfiguration xsuaaServiceConfiguration;
	private final Duration cacheValidityInSeconds;
	private final int cacheSize;

	final com.github.benmanes.caffeine.cache.Cache<String, JwtDecoder> cache;
	private final OAuth2TokenValidator<Jwt> tokenValidators;
	private final Collection<PostValidationAction> postValidationActions;
	private TokenInfoExtractor tokenInfoExtractor;
	private RestOperations restOperations;

	XsuaaJwtDecoder(XsuaaServiceConfiguration xsuaaServiceConfiguration, int cacheValidityInSeconds, int cacheSize,
			OAuth2TokenValidator<Jwt> tokenValidators, Collection<PostValidationAction> postValidationActions) {

		this.cacheValidityInSeconds = Duration.ofSeconds(cacheValidityInSeconds);
		this.cacheSize = cacheSize;
		this.cache = Caffeine.newBuilder().expireAfterWrite(this.cacheValidityInSeconds)
				.maximumSize(this.cacheSize)
				.build();
		this.tokenValidators = tokenValidators;
		this.xsuaaServiceConfiguration = xsuaaServiceConfiguration;

		this.tokenInfoExtractor = new TokenInfoExtractor() {
			@Override
			public String getJku(JWT jwt) {
				return new JSONObject(jwt.getHeader().toString()).optString(CLAIM_JKU, null);
			}

			@Override
			public String getKid(JWT jwt) {
				return new JSONObject(jwt.getHeader().toString()).optString(CLAIM_KID, null);
			}

			@Override
			public String getUaaDomain(JWT jwt) {
				return xsuaaServiceConfiguration.getUaaDomain();
			}
		};
		this.postValidationActions = postValidationActions != null ? postValidationActions : Collections.emptyList();
	}

	@Override
	/**
	 * @throws BadJwtException
	 *             as of version 2.10.0 (instead of JwtException)
	 * @see https://github.com/spring-projects/spring-security/issues/9395
	 * @see https://github.com/spring-projects/spring-security/commit/0c3754c
	 *
	 */
	public Jwt decode(String token) throws BadJwtException {
		Assert.notNull(token, "token is required");
		JWT jwt;

		try {
			jwt = JWTParser.parse(token);
		} catch (ParseException ex) {
			throw new BadJwtException("Error initializing JWT decoder: " + ex.getMessage());
		}
		final Jwt verifiedToken = verifyToken(jwt);
		postValidationActions.forEach(action -> action.perform(verifiedToken));
		return verifiedToken;
	}

	public void setTokenInfoExtractor(TokenInfoExtractor tokenInfoExtractor) {
		this.tokenInfoExtractor = tokenInfoExtractor;
	}

	public void setRestOperations(RestOperations restOperations) {
		this.restOperations = restOperations;
	}

	private Jwt verifyToken(JWT jwt) {
		String kid = null;
		String uaaDomain = null;
		try {
			kid = tokenInfoExtractor.getKid(jwt);
			uaaDomain = tokenInfoExtractor.getUaaDomain(jwt);
			validateJwksParameters(kid, uaaDomain);

			return verifyToken(jwt.getParsedString(), kid, uaaDomain, getZid(jwt));
		} catch (JwtException e) {
			logger.error(e.getMessage());
			// Without kid, or if the retrieved JWKS rejects the key, never fall back to the static key.
			if (uaaDomain != null && (kid == null || e.getCause() instanceof BadJOSEException)) {
				throw e;
			}
			if (uaaDomain != null && hasText(xsuaaServiceConfiguration.getVerificationKey())) {
				logger.warn("Falling back to verificationkey of service credentials for token signature validation.");
			}
			return tryToVerifyWithVerificationKey(jwt.getParsedString(), e);
		}
	}

	@Nullable
	private static String getZid(JWT jwt) {
		String zid;
		try {
			zid = jwt.getJWTClaimsSet().getStringClaim(
					TokenClaims.CLAIM_ZONE_ID);

		} catch (ParseException e) {
			zid = null;
		}
		if (zid != null && zid.isBlank()) {
			zid = null;
		}
		return zid;
	}

	private Jwt verifyToken(String token, String kid, String uaaDomain, String zid) {
		String jku;
		if (!jkuFactories.isEmpty() && isLocalhostDomainWithoutPort(uaaDomain)) {
			if (loggedJkuFactoryDecision.compareAndSet(false, true)) {
				logger.debug(
						"Using XsuaaJkuFactory {} on uaadomain '{}' for backward-compatibility with java-security-test.",
						jkuFactories.get(0).getClass().getName(), uaaDomain);
			}
			try {
				jku = jkuFactories.get(0).create(token);
				if (!isLocalhostUrl(jku)) {
					throw new IllegalArgumentException("JKU is not trusted because it does not target localhost.");
				}
			} catch (IllegalArgumentException | ProviderException | ProviderNotFoundException e) {
				throw new BadJwtException("JKU validation failed: " + e.getMessage());
			}
		} else {
			if (!jkuFactories.isEmpty() && !isLocalhostDomainOrUrl(uaaDomain)
					&& loggedJkuFactoryDecision.compareAndSet(false, true)) {
				logger.warn(
						"Ignoring XsuaaJkuFactory service provider(s) because configured uaadomain does not target localhost. "
								+ "Ensure test dependencies such as java-security-test are not on the production runtime classpath.");
			}
			jku = composeJku(uaaDomain, zid);
		}

		return verifyWithKey(token, jku, kid);
	}

	static boolean isLocalhostDomainWithoutPort(String uaaDomain) {
		if (!hasText(uaaDomain)) {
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
		return hasText(value) && hasHttpScheme(value) && parseLocalhostUri(value) != null;
	}

	private static boolean isLocalhostDomainOrUrl(String uaaDomain) {
		if (!hasText(uaaDomain)) {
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

	private void validateJwksParameters(String kid, String uaadomain) {
		if (kid != null && uaadomain != null) {
			return;
		}
		List<String> nullParams = new ArrayList<>();
		if (kid == null)
			nullParams.add(CLAIM_KID);
		if (uaadomain == null)
			nullParams.add(ServiceConstants.XSUAA.UAA_DOMAIN);

		throw new BadJwtException(String.format("Cannot verify with online token key, %s is null",
				String.join(", ", nullParams)));
	}

	private String composeJku(String uaaDomain, String zid) {
		String zidQueryParam = zid != null ? "?zid=" + zid : "";

		// uaaDomain in configuration is always without a schema, but for testing
		// purpose http schema can be used
		if (uaaDomain.startsWith("http://")) {
			return uaaDomain + "/token_keys" + zidQueryParam;
		}
		return "https://" + uaaDomain + "/token_keys" + zidQueryParam;
	}

	@java.lang.SuppressWarnings("squid:S2259")
	private Jwt verifyWithKey(String token, String jku, String kid) {
		String cacheKey = jku + kid;
		JwtDecoder decoder = cache.get(cacheKey, k -> this.getDecoder(jku));
		return decoder.decode(token);
	}

	private JwtDecoder getDecoder(String jku) {
		Cache jwkSetCache = new ConcurrentMapCache("jwkSetCache", Caffeine.newBuilder()
				.expireAfterWrite(this.cacheValidityInSeconds)
				.maximumSize(this.cacheSize)
				.build().asMap(), false);
		JwkSetUriJwtDecoderBuilder jwkSetUriJwtDecoderBuilder = NimbusJwtDecoder
				.withJwkSetUri(jku)
				.cache(jwkSetCache);
		if (restOperations != null) {
			jwkSetUriJwtDecoderBuilder.restOperations(restOperations);
		}
		NimbusJwtDecoder jwtDecoder = jwkSetUriJwtDecoderBuilder.build();
		jwtDecoder.setJwtValidator(tokenValidators);
		return jwtDecoder;
	}

	private Jwt tryToVerifyWithVerificationKey(String token, JwtException verificationException) {
		logger.debug("Falling back to token validation with verificationkey");
		String verificationKey = xsuaaServiceConfiguration.getVerificationKey();
		if (!hasText(verificationKey)) {
			throw verificationException;
		}
		return verifyWithVerificationKey(token, verificationKey, verificationException);
	}

	private Jwt verifyWithVerificationKey(String token, String verificationKey,
			JwtException onlineVerificationException) {
		try {
			RSAPublicKey rsaPublicKey = createPublicKey(verificationKey);
			NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(rsaPublicKey).build();
			decoder.setJwtValidator(tokenValidators);
			return decoder.decode(token);
		} catch (NoSuchAlgorithmException | IllegalArgumentException | InvalidKeySpecException e) {
			logger.error("Jwt signature validation with fallback verificationkey failed: {}", e.getMessage());
			throw new JwtException("Jwt validation with fallback verificationkey failed", onlineVerificationException);
		}
	}

	private static String extractKey(String pemEncodedKey) {
		return pemEncodedKey
				.replace("\n", "")
				.replace("\\n", "")
				.replace("\r", "")
				.replace("\\r", "")
				.replace("-----BEGIN PUBLIC KEY-----", "")
				.replace("-----END PUBLIC KEY-----", "");
	}

	private RSAPublicKey createPublicKey(String pemEncodedPublicKey)
			throws NoSuchAlgorithmException, InvalidKeySpecException {
		logger.debug("verificationkey={}", pemEncodedPublicKey);
		String key = extractKey(pemEncodedPublicKey);
		logger.debug("RSA public key n+e={}", key);
		byte[] decodedKey = Base64.getDecoder().decode(key);
		X509EncodedKeySpec specX509 = new X509EncodedKeySpec(decodedKey);

		KeyFactory keyFactory = KeyFactory.getInstance("RSA");
		RSAPublicKey rsaPublicKeyX509 = (RSAPublicKey) keyFactory.generatePublic(specX509);
		logger.debug("parsed RSA e={}, n={}", rsaPublicKeyX509.getPublicExponent(), rsaPublicKeyX509.getModulus());
		return rsaPublicKeyX509;
	}

}
