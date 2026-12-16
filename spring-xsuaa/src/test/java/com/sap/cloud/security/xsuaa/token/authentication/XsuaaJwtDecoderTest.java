/**
 * SPDX-FileCopyrightText: 2018-2023 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.xsuaa.token.authentication;

import com.sap.cloud.security.xsuaa.XsuaaCredentials;
import com.sap.cloud.security.xsuaa.XsuaaServiceConfiguration;
import com.sap.cloud.security.xsuaa.XsuaaServiceConfigurationCustom;
import com.sap.cloud.security.xsuaa.XsuaaServiceConfigurationDefault;
import com.sap.cloud.security.xsuaa.token.TokenClaims;
import org.apache.commons.io.IOUtils;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.web.client.RestOperations;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;

@RunWith(SpringRunner.class)
@TestPropertySource("/XsuaaJwtDecoderTest.properties")
@ContextConfiguration(classes = XsuaaServiceConfigurationDefault.class)
public class XsuaaJwtDecoderTest {

	@Autowired
	XsuaaServiceConfiguration configurationWithVerificationKey;

	XsuaaServiceConfiguration configuration = new XsuaaServiceConfigurationCustom(new XsuaaCredentials());
	private String rsaToken;
	private String ccToken;
	private String jwks;

	@Before
	public void setUp() throws IOException {
		rsaToken = IOUtils.resourceToString("/accessTokenRSA256WithVerificationKey.txt", StandardCharsets.UTF_8);
		ccToken = IOUtils.resourceToString("/token_cc.txt", StandardCharsets.UTF_8);
		jwks = IOUtils.resourceToString("/jwks.json", StandardCharsets.UTF_8);
	}

	@Test
	public void decode_withJwks_cache_disabled() {
		RestOperations restTemplate = Mockito.mock(RestOperations.class);
		Mockito.when(restTemplate.exchange(any(), eq(String.class))).thenReturn(ResponseEntity.ok().body(jwks));

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(configurationWithVerificationKey)
				.withDecoderCacheTime(0)
				.withRestOperations(restTemplate)
				.build();

		assertThat(cut.decode(rsaToken).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID)).isEqualTo("sb-clientId!t0815");
		assertThat(cut.decode(rsaToken).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID)).isEqualTo("sb-clientId!t0815");

		Mockito.verify(restTemplate, times(2)).exchange(any(), eq(String.class));
	}

	@Test
	public void decode_withJwks_cache_default() {
		RestOperations restTemplate = Mockito.mock(RestOperations.class);
		Mockito.when(restTemplate.exchange(any(), eq(String.class))).thenReturn(ResponseEntity.ok().body(jwks));

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(configurationWithVerificationKey)
				.withRestOperations(restTemplate)
				.build();

		assertThat(cut.decode(rsaToken).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID)).isEqualTo("sb-clientId!t0815");
		assertThat(cut.decode(rsaToken).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID)).isEqualTo("sb-clientId!t0815");

		Mockito.verify(restTemplate, times(1)).exchange(any(), eq(String.class));
	}

	@Test
	public void decode_withFallbackVerificationKey() {
		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(configurationWithVerificationKey).build();

		assertThat(cut.decode(rsaToken).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID)).isEqualTo("sb-clientId!t0815");
	}

	@Test
	public void decode_withInvalidFallbackVerificationKey_withoutUaaDomain() {
		XsuaaServiceConfiguration config = Mockito.mock(XsuaaServiceConfiguration.class);
		Mockito.when(config.getVerificationKey()).thenReturn(
				"xsuaa.verificationkey=-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm1QaZzMjtEfHdimrHP3/2Yr+1z685eiOUlwybRVG9i8wsgOUh+PUGuQL8hgulLZWXU5MbwBLTECAEMQbcRTNVTolkq4i67EP6JesHJIFADbK1Ni0KuMcPuiyOLvDKiDEMnYG1XP3X3WCNfsCVT9YoU+lWIrZr/ZsIvQri8jczr4RkynbTBsPaAOygPUlipqDrpadMO1momNCbea/o6GPn38LxEw609ItfgDGhL6f/yVid5pFzZQWb+9l6mCuJww0hnhO6gt6Rv98OWDty9G0frWAPyEfuIW9B+mR/2vGhyU9IbbWpvFXiy9RVbbsM538TCjd5JF2dJvxy24addC4oQIDAQAB-----END PUBLIC KEY-----");

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(config).build();

		assertThatThrownBy(() -> cut.decode(rsaToken)).isInstanceOf(JwtException.class)
				.hasMessageContaining("Jwt validation with fallback verificationkey failed");
	}

	@Test
	public void decode_withFallbackVerificationKey_remoteKeyFetchFailed() {
		XsuaaServiceConfiguration config = Mockito.mock(XsuaaServiceConfiguration.class);
		Mockito.when(config.getVerificationKey()).thenReturn(
				"-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm1QaZzMjtEfHdimrHP3/2Yr+1z685eiOUlwybRVG9i8wsgOUh+PUGuQL8hgulLZWXU5MbwBLTECAEMQbcRTNVTolkq4i67EP6JesHJIFADbK1Ni0KuMcPuiyOLvDKiDEMnYG1XP3X3WCNfsCVT9YoU+lWIrZr/ZsIvQri8jczr4RkynbTBsPaAOygPUlipqDrpadMO1momNCbea/o6GPn38LxEw609ItfgDGhL6f/yVid5pFzZQWb+9l6mCuJww0hnhO6gt6Rv98OWDty9G0frWAPyEfuIW9B+mR/2vGhyU9IbbWpvFXiy9RVbbsM538TCjd5JF2dJvxy24addC4oQIDAQAB-----END PUBLIC KEY-----");
		Mockito.when(config.getUaaDomain()).thenReturn("localhost");
		Mockito.when(config.getClientId()).thenReturn("sb-clientId!t0815");

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(config).build();
		final Jwt jwt = cut.decode(rsaToken);

		assertThat(jwt.getAudience().get(0)).isEqualTo("sb-clientId!t0815");
	}

	@Test
	public void decode_withNonMatchingVerificationKey_throwsException() {
		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(configuration).build();

		assertThatThrownBy(() -> cut.decode(ccToken)).isInstanceOf(JwtException.class)
				.hasMessageContaining("Cannot verify with online token key, kid, uaadomain is null");
	}

	@Test
	public void decode_withNonLocalhostUaaDomain_ignoresJkuFactoryAndUsesConfiguredDomain() {
		XsuaaServiceConfiguration config = Mockito.mock(XsuaaServiceConfiguration.class);
		Mockito.when(config.getUaaDomain()).thenReturn("authentication.eu10.hana.ondemand.com");
		Mockito.when(config.getClientId()).thenReturn("sb-clientId!t0815");
		RestOperations restTemplate = Mockito.mock(RestOperations.class);
		Mockito.when(restTemplate.exchange(any(), eq(String.class))).thenReturn(ResponseEntity.ok().body(jwks));

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(config)
				.withRestOperations(restTemplate)
				.build();

		assertThat(cut.decode(rsaToken).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID)).isEqualTo("sb-clientId!t0815");
		Mockito.verify(restTemplate, times(1)).exchange(
				Mockito.argThat(req -> "https://authentication.eu10.hana.ondemand.com/token_keys"
						.equals(req.getUrl().toString())),
				eq(String.class));
	}

	@Test
	public void decode_withLocalhostUaaDomain_rejectsSubstringBypassJku() {
		XsuaaServiceConfiguration config = Mockito.mock(XsuaaServiceConfiguration.class);
		Mockito.when(config.getUaaDomain()).thenReturn("localhost");
		Mockito.when(config.getClientId()).thenReturn("sb-clientId!t0815");
		RestOperations restTemplate = Mockito.mock(RestOperations.class);

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(config)
				.withRestOperations(restTemplate)
				.build();

		String maliciousHeader = java.util.Base64.getUrlEncoder().withoutPadding()
				.encodeToString("{\"jku\":\"https://localhost.evil.com/token_keys\",\"kid\":\"default-kid\",\"alg\":\"RS256\"}"
						.getBytes(StandardCharsets.UTF_8));
		String[] sections = rsaToken.split("\\.");
		String forgedToken = maliciousHeader + "." + sections[1] + "." + sections[2];

		assertThatThrownBy(() -> cut.decode(forgedToken)).isInstanceOf(JwtException.class)
				.hasMessageContaining("does not target localhost");
		Mockito.verifyNoInteractions(restTemplate);
	}

	@Test
	public void localhostChecksAreStrict() {
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort("localhost")).isTrue();
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort("http://localhost")).isTrue();
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort("127.0.0.1")).isTrue();
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort("localhost:8080")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort("localhost.evil.com")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort("authentication.eu10.hana.ondemand.com")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostDomainWithoutPort(null)).isFalse();

		assertThat(XsuaaJwtDecoder.isLocalhostUrl("http://localhost:1234/token_keys")).isTrue();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl("https://127.0.0.1/token_keys?zid=test")).isTrue();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl("localhost/token_keys")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl("https://localhost.evil.com/token_keys")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl("https://evil.com/token_keys?x=localhost")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl("https://localhost@evil.com/token_keys")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl("http://localhost#fragment")).isFalse();
		assertThat(XsuaaJwtDecoder.isLocalhostUrl(null)).isFalse();
	}

	@Test
	public void decode_keyNotInJwks_doesNotFallBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		final JwtDecoder cut = decoderWithJwks(keyPair, ResponseEntity.ok().body(jwks));

		assertThatThrownBy(() -> cut.decode(signedToken(keyPair, "unknown-key-id")))
				.isInstanceOf(JwtException.class)
				.hasMessageNotContaining("fallback");
	}

	@Test
	public void decode_keyInJwksDoesNotMatch_doesNotFallBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		final JwtDecoder cut = decoderWithJwks(keyPair, ResponseEntity.ok().body(jwks));

		assertThatThrownBy(() -> cut.decode(signedToken(keyPair, "default-kid")))
				.isInstanceOf(JwtException.class)
				.hasMessageNotContaining("fallback");
	}

	@Test
	public void decode_missingKid_doesNotFallBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		final JwtDecoder cut = decoderWithJwks(keyPair, ResponseEntity.ok().body(jwks));

		assertThatThrownBy(() -> cut.decode(signedToken(keyPair, null)))
				.isInstanceOf(JwtException.class)
				.hasMessageContaining("kid is null");
	}

	@Test
	public void decode_jwksUnavailable_fallsBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		final JwtDecoder cut = decoderWithJwks(keyPair, ResponseEntity.internalServerError().build());

		assertThat(cut.decode(signedToken(keyPair, "unknown-key-id")).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID))
				.isEqualTo("sb-clientId!t0815");
	}

	@Test
	public void decode_withoutUaaDomain_fallsBackToVerificationKey() throws Exception {
		KeyPair keyPair = generateKeyPair();
		XsuaaServiceConfiguration config = Mockito.mock(XsuaaServiceConfiguration.class);
		Mockito.when(config.getClientId()).thenReturn("sb-clientId!t0815");
		Mockito.when(config.getVerificationKey()).thenReturn(pem(keyPair.getPublic()));

		final JwtDecoder cut = new XsuaaJwtDecoderBuilder(config).build();

		assertThat(cut.decode(signedToken(keyPair, null)).getClaimAsString(TokenClaims.CLAIM_CLIENT_ID))
				.isEqualTo("sb-clientId!t0815");
	}

	private static JwtDecoder decoderWithJwks(KeyPair keyPair, ResponseEntity<String> jwksResponse) {
		XsuaaServiceConfiguration config = Mockito.mock(XsuaaServiceConfiguration.class);
		Mockito.when(config.getUaaDomain()).thenReturn("authentication.eu10.hana.ondemand.com");
		Mockito.when(config.getClientId()).thenReturn("sb-clientId!t0815");
		Mockito.when(config.getVerificationKey()).thenReturn(pem(keyPair.getPublic()));
		RestOperations restTemplate = Mockito.mock(RestOperations.class);
		Mockito.when(restTemplate.exchange(any(), eq(String.class))).thenReturn(jwksResponse);

		return new XsuaaJwtDecoderBuilder(config)
				.withRestOperations(restTemplate)
				.build();
	}

	private static String pem(PublicKey publicKey) {
		return "-----BEGIN PUBLIC KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(publicKey.getEncoded())
				+ "\n-----END PUBLIC KEY-----";
	}

	private static KeyPair generateKeyPair() throws NoSuchAlgorithmException {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		return generator.generateKeyPair();
	}

	private static String signedToken(KeyPair keyPair, String kid) throws Exception {
		Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
		String header = kid == null ? "{\"alg\":\"RS256\"}" : "{\"alg\":\"RS256\",\"kid\":\"" + kid + "\"}";
		String payload = "{\"aud\":[\"sb-clientId!t0815\"],\"cid\":\"sb-clientId!t0815\",\"zid\":\"uaa\","
				+ "\"exp\":6974031600}";
		String signingInput = encoder.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
				+ encoder.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
		Signature signature = Signature.getInstance("SHA256withRSA");
		signature.initSign(keyPair.getPrivate());
		signature.update(signingInput.getBytes(StandardCharsets.UTF_8));
		return signingInput + "." + encoder.encodeToString(signature.sign());
	}

}