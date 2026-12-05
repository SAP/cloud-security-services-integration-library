/**
 * SPDX-FileCopyrightText: 2018-2023 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.test.integration.ssrf;

import com.sap.cloud.security.client.ApacheHttpClient4Executor;
import com.sap.cloud.security.client.CustomHttpClientAdapter;
import com.sap.cloud.security.client.SecurityHttpClient;
import com.sap.cloud.security.config.OAuth2ServiceConfigurationBuilder;
import com.sap.cloud.security.config.Service;
import com.sap.cloud.security.test.extension.SecurityTestExtension;
import com.sap.cloud.security.token.Token;
import com.sap.cloud.security.token.validation.CombiningValidator;
import com.sap.cloud.security.token.validation.ValidationResult;
import com.sap.cloud.security.token.validation.validators.JwtValidatorBuilder;
import org.apache.http.client.methods.HttpUriRequest;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;

/**
 * SSRF (Server Side Request Forgery) regression tests for the IAS / OIDC validation path.
 * <p>
 * The IAS signature validator ({@code SapIdJwtSignatureValidator}) resolves the JWKS URI by fetching the OIDC
 * {@code .well-known} document from the domain contained in the token's {@code iss} claim. That claim is
 * attacker-controlled, so the safety of this path depends entirely on {@code JwtIssuerValidator} rejecting an
 * untrusted issuer BEFORE the signature validator runs - i.e. on the default validator chain order plus
 * {@code CombiningValidator}'s stop-on-first-failure behaviour.
 * <p>
 * These tests lock in that invariant: a token whose {@code iss} points at an attacker-controlled host must be
 * rejected AND must not cause any outbound HTTP request (no OIDC discovery / JWKS fetch to the attacker). This is
 * the IAS counterpart of {@link JavaSSRFAttackTest}, which covers the XSUAA path.
 */
class IasSSRFAttackTest {

	@RegisterExtension
	static SecurityTestExtension extension = SecurityTestExtension.forService(Service.IAS)
			.setKeys("/publicKey.txt", "/privateKey.txt");

	@ParameterizedTest
	@ValueSource(strings = {
			"https://malicious.attacker.test",
			"https://localhost.attacker.test",
			"https://trusted.localhost@attacker.test"
	})
	void maliciousIssuerIsRejectedAndTriggersNoOutboundRequest(String maliciousIssuer) throws IOException {
		OAuth2ServiceConfigurationBuilder configuration = extension.getContext()
				.getOAuth2ServiceConfigurationBuilderFromFile("/ias-simple/vcap_services-single.json");

		// Spy a real HttpClient so we can assert whether any outbound request is made.
		CloseableHttpClient realHttpClient = HttpClients.createDefault();
		CloseableHttpClient spyHttpClient = Mockito.spy(realHttpClient);
		SecurityHttpClient httpClient = new CustomHttpClientAdapter(
				new ApacheHttpClient4Executor(spyHttpClient),
				() -> {});

		// Otherwise-valid IAS token, but with an attacker-controlled issuer.
		Token token = extension.getContext().getJwtGeneratorFromFile("/ias-simple/token.json")
				.withClaimValue("iss", maliciousIssuer)
				.createToken();

		CombiningValidator<Token> tokenValidator = JwtValidatorBuilder
				.getInstance(configuration.build())
				.withHttpClient(httpClient)
				.build();

		ValidationResult result = tokenValidator.validate(token);

		assertThat(result.isValid())
				.as("token with attacker-controlled issuer '%s' must be rejected", maliciousIssuer)
				.isFalse();

		// The issuer check must short-circuit BEFORE the signature validator fetches the OIDC
		// .well-known / JWKS from the attacker-controlled issuer domain. No request may leave the process.
		Mockito.verify(spyHttpClient, never()).execute(any(HttpUriRequest.class));

		realHttpClient.close();
	}
}
