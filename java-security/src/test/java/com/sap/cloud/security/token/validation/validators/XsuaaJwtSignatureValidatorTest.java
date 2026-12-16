/**
 * SPDX-FileCopyrightText: 2018-2023 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.token.validation.validators;

import com.sap.cloud.security.config.OAuth2ServiceConfiguration;
import com.sap.cloud.security.config.Service;
import com.sap.cloud.security.token.Token;
import com.sap.cloud.security.token.XsuaaToken;
import com.sap.cloud.security.token.validation.ValidationResult;
import com.sap.cloud.security.token.validation.XsuaaJkuFactory;
import com.sap.cloud.security.xsuaa.client.OAuth2ServiceException;
import com.sap.cloud.security.xsuaa.client.OAuth2TokenKeyService;
import com.sap.cloud.security.xsuaa.client.OidcConfigurationService;
import com.sap.cloud.security.xsuaa.http.HttpHeaders;
import org.apache.commons.io.IOUtils;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mockito.Mockito;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicInteger;

import static com.sap.cloud.security.config.ServiceConstants.XSUAA.UAA_DOMAIN;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

public class XsuaaJwtSignatureValidatorTest {
	@Rule
	public TemporaryFolder temporaryFolder = new TemporaryFolder();

	private Token xsuaaToken;
	private Token xsuaaTokenSignedWithVerificationKey; // signed with verificationkey (from configuration)

	private JwtSignatureValidator cut;
	private OAuth2TokenKeyService tokenKeyServiceMock;
	private OAuth2ServiceConfiguration mockConfiguration;

	@Before
	public void setup() throws IOException {
		/**
		 * Header -------- { "alg": "RS256", "jku":
		 * "https://authentication.stagingaws.hanavlab.ondemand.com/token_keys", "kid":
		 * "key-id-1" } Payload -------- { "iss":
		 * "http://localhost:8080/uaa/oauth/token" }
		 */
		xsuaaToken = new XsuaaToken(IOUtils.resourceToString("/xsuaaCCAccessTokenRSA256.txt", UTF_8));
		/**
		 * Header -------- { "jku": "http://localhost:65148/token_keys", "alg": "RS256"
		 * }
		 */
		xsuaaTokenSignedWithVerificationKey = new XsuaaToken(
				IOUtils.resourceToString("/xsuaaAccessTokenRSA256_signedWithVerificationKey.txt", UTF_8));

		mockConfiguration = Mockito.mock(OAuth2ServiceConfiguration.class);
		when(mockConfiguration.getService()).thenReturn(Service.XSUAA);
		when(mockConfiguration.getProperty(UAA_DOMAIN)).thenReturn("authentication.stagingaws.hanavlab.ondemand.com");

		tokenKeyServiceMock = Mockito.mock(OAuth2TokenKeyService.class);
		when(tokenKeyServiceMock
				.retrieveTokenKeys(
						URI.create("https://authentication.stagingaws.hanavlab.ondemand.com/token_keys?zid=uaa"),
						Map.of(HttpHeaders.X_ZID, "uaa")))
				.thenReturn(IOUtils.resourceToString("/jsonWebTokenKeys.json", UTF_8));

		cut = new XsuaaJwtSignatureValidator(
				mockConfiguration,
				OAuth2TokenKeyServiceWithCache.getInstance().withTokenKeyService(tokenKeyServiceMock),
				OidcConfigurationServiceWithCache.getInstance()
						.withOidcConfigurationService(Mockito.mock(OidcConfigurationService.class)));
	}

	@Test
	public void classpathProviderCannotOverrideConfiguredTrustAnchor() throws Exception {
		Path directory = temporaryFolder.newFolder().toPath();
		Path descriptor = directory.resolve("META-INF/services/" + XsuaaJkuFactory.class.getName());
		Files.createDirectories(descriptor.getParent());
		Files.writeString(descriptor, UntrustedJkuFactory.class.getName());
		UntrustedJkuFactory.calls.set(0);
		when(tokenKeyServiceMock.retrieveTokenKeys(eq(URI.create(UntrustedJkuFactory.JWKS)), anyMap()))
				.thenReturn(IOUtils.resourceToString("/jsonWebTokenKeys.json", UTF_8));

		ClassLoader previous = Thread.currentThread().getContextClassLoader();
		try (URLClassLoader loader = new URLClassLoader(new URL[] { directory.toUri().toURL() }, previous)) {
			Thread.currentThread().setContextClassLoader(loader);
			assertThat(ServiceLoader.load(XsuaaJkuFactory.class).iterator().hasNext(), is(true));
			JwtSignatureValidator validator = new XsuaaJwtSignatureValidator(mockConfiguration,
					OAuth2TokenKeyServiceWithCache.getInstance().withTokenKeyService(tokenKeyServiceMock),
					OidcConfigurationServiceWithCache.getInstance()
							.withOidcConfigurationService(Mockito.mock(OidcConfigurationService.class)));
			assertThat(validator.validate(xsuaaToken).isValid(), is(true));
			assertThat(UntrustedJkuFactory.calls.get(), is(0));
		} finally {
			Thread.currentThread().setContextClassLoader(previous);
		}
	}

	@Test
	public void localhostProviderOutputMustStillTargetLocalhost() throws Exception {
		Path directory = temporaryFolder.newFolder().toPath();
		Path descriptor = directory.resolve("META-INF/services/" + XsuaaJkuFactory.class.getName());
		Files.createDirectories(descriptor.getParent());
		Files.writeString(descriptor, UntrustedJkuFactory.class.getName());
		UntrustedJkuFactory.calls.set(0);
		when(mockConfiguration.getProperty(UAA_DOMAIN)).thenReturn("localhost");

		ClassLoader previous = Thread.currentThread().getContextClassLoader();
		try (URLClassLoader loader = new URLClassLoader(new URL[] { directory.toUri().toURL() }, previous)) {
			Thread.currentThread().setContextClassLoader(loader);
			JwtSignatureValidator validator = new XsuaaJwtSignatureValidator(mockConfiguration,
					OAuth2TokenKeyServiceWithCache.getInstance().withTokenKeyService(tokenKeyServiceMock),
					OidcConfigurationServiceWithCache.getInstance()
							.withOidcConfigurationService(Mockito.mock(OidcConfigurationService.class)));
			ValidationResult result = validator.validate(xsuaaToken);
			assertThat(result.isErroneous(), is(true));
			assertThat(result.getErrorDescription(), containsString("does not target localhost"));
			assertThat(UntrustedJkuFactory.calls.get(), is(1));
		} finally {
			Thread.currentThread().setContextClassLoader(previous);
		}
	}

	@Test
	public void missingUaaDomainDoesNotActivateProviderAndFailsClosed() throws Exception {
		Path directory = temporaryFolder.newFolder().toPath();
		Path descriptor = directory.resolve("META-INF/services/" + XsuaaJkuFactory.class.getName());
		Files.createDirectories(descriptor.getParent());
		Files.writeString(descriptor, UntrustedJkuFactory.class.getName());
		UntrustedJkuFactory.calls.set(0);
		when(mockConfiguration.getProperty(UAA_DOMAIN)).thenReturn(null);

		ClassLoader previous = Thread.currentThread().getContextClassLoader();
		try (URLClassLoader loader = new URLClassLoader(new URL[] { directory.toUri().toURL() }, previous)) {
			Thread.currentThread().setContextClassLoader(loader);
			JwtSignatureValidator validator = new XsuaaJwtSignatureValidator(mockConfiguration,
					OAuth2TokenKeyServiceWithCache.getInstance().withTokenKeyService(tokenKeyServiceMock),
					OidcConfigurationServiceWithCache.getInstance()
							.withOidcConfigurationService(Mockito.mock(OidcConfigurationService.class)));
			ValidationResult result = validator.validate(xsuaaToken);
			assertThat(result.isErroneous(), is(true));
			assertThat(result.getErrorDescription(), containsString("mandatory uaadomain"));
			assertThat(UntrustedJkuFactory.calls.get(), is(0));
		} finally {
			Thread.currentThread().setContextClassLoader(previous);
		}
	}

	@Test
	public void localhostDomainChecksAreStrict() {
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("localhost"), is(true));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("http://localhost"), is(true));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("https://localhost"), is(true));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("127.0.0.1"), is(true));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("http://127.0.0.1"), is(true));

		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("http://localhost:8080"), is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("localhost:8080"), is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("localhost.evil.com"), is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("http://localhost.evil.com"), is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("localhost/token_keys"), is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort("authentication.eu10.hana.ondemand.com"),
				is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort(null), is(false));
		assertThat(XsuaaJwtSignatureValidator.isLocalhostDomainWithoutPort(" "), is(false));
	}

	public static class UntrustedJkuFactory implements XsuaaJkuFactory {
		private static final String JWKS = "https://attacker.example.invalid/jwks?marker=localhost";
		private static final AtomicInteger calls = new AtomicInteger();

		@Override
		public String create(String token) {
			calls.incrementAndGet();
			return JWKS;
		}
	}

	@Test
	public void xsuaa_RSASignatureMatchesJWKS() {
		assertThat(cut.validate(xsuaaToken).isValid(), is(true));
	}

	@Test
	public void onlineVerificationFails_noVerificationKey() throws IOException {
		when(tokenKeyServiceMock
				.retrieveTokenKeys(
						URI.create("https://authentication.stagingaws.hanavlab.ondemand.com/token_keys?zid=uaa"),
						Map.of(HttpHeaders.X_ZID, "uaa")))
				.thenThrow(new OAuth2ServiceException("Error retrieving token keys"));

		ValidationResult result = cut.validate(xsuaaToken);
		assertThat(result.isErroneous(), is(true));
		assertThat(result.getErrorDescription(), containsString("JWKS could not be fetched"));
	}

	@Test
	public void onlineVerificationFails_withNotWorkingVerificationKey() throws IOException {
		when(tokenKeyServiceMock
				.retrieveTokenKeys(
						URI.create("https://authentication.stagingaws.hanavlab.ondemand.com/token_keys?zid=uaa"),
						Map.of(HttpHeaders.X_ZID, "uaa")))
				.thenThrow(new OAuth2ServiceException("Error retrieving token keys"));
		when(mockConfiguration.hasProperty("verificationkey")).thenReturn(true);
		when(mockConfiguration.getProperty("verificationkey")).thenReturn(
				"""
						-----BEGIN PUBLIC KEY-----
						MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm1QaZzMjtEfHdimrHP3/
						oQIDAQAB
						-----END PUBLIC KEY-----""");
		ValidationResult result = cut.validate(xsuaaToken);
		assertThat(result.isErroneous(), is(true));
		assertThat(result.getErrorDescription(), containsString("JWKS could not be fetched"));
	}

	@Test
	public void legacyMode_SignatureMatchesVerificationkey() throws IOException {
		useLegacyModeWithUnavailableJwks();
		when(mockConfiguration.hasProperty("verificationkey")).thenReturn(true);
		when(mockConfiguration.getProperty("verificationkey")).thenReturn(
				"""
						-----BEGIN PUBLIC KEY-----
						MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm1QaZzMjtEfHdimrHP3/
						2Yr+1z685eiOUlwybRVG9i8wsgOUh+PUGuQL8hgulLZWXU5MbwBLTECAEMQbcRTN
						VTolkq4i67EP6JesHJIFADbK1Ni0KuMcPuiyOLvDKiDEMnYG1XP3X3WCNfsCVT9Y
						oU+lWIrZr/ZsIvQri8jczr4RkynbTBsPaAOygPUlipqDrpadMO1momNCbea/o6GP
						n38LxEw609ItfgDGhL6f/yVid5pFzZQWb+9l6mCuJww0hnhO6gt6Rv98OWDty9G0
						frWAPyEfuIW9B+mR/2vGhyU9IbbWpvFXiy9RVbbsM538TCjd5JF2dJvxy24addC4
						oQIDAQAB
						-----END PUBLIC KEY-----""");
		assertThat(cut.validate(xsuaaTokenSignedWithVerificationKey).isValid(), is(true));
	}

	@Test
	public void validationFails_whenVerificationKeyIsInvalid() throws IOException {
		useLegacyModeWithoutMatchingKey();
		when(mockConfiguration.hasProperty("verificationkey")).thenReturn(true);
		when(mockConfiguration.getProperty("verificationkey")).thenReturn("INVALIDKEY");

		ValidationResult result = cut.validate(xsuaaTokenSignedWithVerificationKey);
		assertThat(result.isErroneous(), is(true));
		assertThat(result.getErrorDescription(), containsString("Fallback validation key"));
	}

	@Test
	public void validationFails_whenSignatureOfGeneratedTokenDoesNotMatchVerificationkey() throws IOException {
		useLegacyModeWithUnavailableJwks();
		when(mockConfiguration.hasProperty("verificationkey")).thenReturn(true);
		when(mockConfiguration.getProperty("verificationkey")).thenReturn(
				"-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm1QaZzMjtEfHdimrHP3/2Yr+1z685eiOUlwybRVG9i8wsgOUh+PUGuQL8hgulLZWXU5MbwBLTECAEMQbcRTNVTolkq4i67EP6JesHJIFADbK1Ni0KuMcPuiyOLvDKiDEMnYG1XP3X3WCNfsCVT9YoU+lWIrZr/ZsIvQri8jczr4RkynbTBsPaAOygPUlipqDrpadMO1momNCbea/o6GPn38LxEw609ItfgDGhL6f/yVid5pFzZQWb+9l6mCuJww0hnhO6gt6Rv98OWDty9G0frWAPyEfuIW9B+mR/3vGhyU9IbbWpvFXiy9RVbbsM538TCjd5JF2dJvxy24addC4oQIDAQAB-----END PUBLIC KEY-----");

		ValidationResult result = cut.validate(xsuaaTokenSignedWithVerificationKey);
		assertThat(result.isErroneous(), is(true));
		assertThat(result.getErrorDescription(), containsString("Signature of Jwt Token is not valid"));
		assertThat(result.getErrorDescription(),
				containsString("(Signature: CetA62rQSNRj93S9mqaHrKJyzONKeEKcEJ9O5wObRD_"));
	}

	@Test
	public void keyNotInJwks_doesNotFallBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		configureVerificationKey(keyPair.getPublic());

		ValidationResult result = cut.validate(signedToken(keyPair, "unknown-key-id"));

		assertThat(result.isErroneous(), is(true));
		assertThat(result.getErrorDescription(), containsString("Key with kid unknown-key-id not found in JWKS"));
	}

	@Test
	public void missingKid_doesNotFallBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		configureVerificationKey(keyPair.getPublic());

		ValidationResult result = cut.validate(signedToken(keyPair, null));

		assertThat(result.isErroneous(), is(true));
		assertThat(result.getErrorDescription(), containsString("does not contain the mandatory kid header"));
	}

	@Test
	public void jwksUnavailable_fallsBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		configureVerificationKey(keyPair.getPublic());
		when(tokenKeyServiceMock
				.retrieveTokenKeys(
						URI.create("https://authentication.stagingaws.hanavlab.ondemand.com/token_keys?zid=uaa"),
						Map.of(HttpHeaders.X_ZID, "uaa")))
				.thenThrow(new OAuth2ServiceException("Error retrieving token keys"));

		assertThat(cut.validate(signedToken(keyPair, "unknown-key-id")).isValid(), is(true));
	}

	@Test
	public void legacyMode_keyNotInJwks_fallsBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		configureVerificationKey(keyPair.getPublic());
		useLegacyModeWithoutMatchingKey();

		assertThat(cut.validate(signedToken(keyPair, null)).isValid(), is(true));
	}

	private void useLegacyModeWithUnavailableJwks() throws IOException {
		when(mockConfiguration.isLegacyMode()).thenReturn(true);
		when(mockConfiguration.getUrl()).thenReturn(URI.create("https://legacy.example.org"));
		when(tokenKeyServiceMock.retrieveTokenKeys(eq(URI.create("https://legacy.example.org/token_keys")), anyMap()))
				.thenThrow(new OAuth2ServiceException("Error retrieving token keys"));
	}

	private void useLegacyModeWithoutMatchingKey() throws IOException {
		when(mockConfiguration.isLegacyMode()).thenReturn(true);
		when(mockConfiguration.getUrl()).thenReturn(URI.create("https://legacy.example.org"));
		when(tokenKeyServiceMock.retrieveTokenKeys(eq(URI.create("https://legacy.example.org/token_keys")), anyMap()))
				.thenReturn(IOUtils.resourceToString("/jsonWebTokenKeys.json", UTF_8)
						.replace("legacy-token-key", "other-key-id"));
	}

	private void configureVerificationKey(PublicKey publicKey) {
		when(mockConfiguration.hasProperty("verificationkey")).thenReturn(true);
		when(mockConfiguration.getProperty("verificationkey")).thenReturn("-----BEGIN PUBLIC KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes(UTF_8)).encodeToString(publicKey.getEncoded())
				+ "\n-----END PUBLIC KEY-----");
	}

	private static KeyPair generateKeyPair() throws NoSuchAlgorithmException {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		return generator.generateKeyPair();
	}

	private static Token signedToken(KeyPair keyPair, String kid) throws Exception {
		Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
		String header = kid == null ? "{\"alg\":\"RS256\"}" : "{\"alg\":\"RS256\",\"kid\":\"" + kid + "\"}";
		String payload = "{\"zid\":\"uaa\",\"app_tid\":\"uaa\",\"cid\":\"sb-clientId!t0815\"}";
		String signingInput = encoder.encodeToString(header.getBytes(UTF_8)) + "."
				+ encoder.encodeToString(payload.getBytes(UTF_8));
		Signature signature = Signature.getInstance("SHA256withRSA");
		signature.initSign(keyPair.getPrivate());
		signature.update(signingInput.getBytes(UTF_8));
		return new XsuaaToken(signingInput + "." + encoder.encodeToString(signature.sign()));
	}

}
