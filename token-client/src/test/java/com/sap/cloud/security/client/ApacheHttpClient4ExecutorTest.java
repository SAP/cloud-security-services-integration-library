/**
 * SPDX-FileCopyrightText: 2018-2023 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.client;

import org.apache.http.impl.client.CloseableHttpClient;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.net.URI;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Verifies that the deprecated Apache HttpClient 4 executor rejects CR/LF in header values, matching the guard in
 * {@link JavaHttpClientAdapter}, so an attacker-influenced header value cannot inject additional headers or split the
 * request. Apache HttpClient 4's {@code addHeader} does not reject CR/LF on its own.
 */
@SuppressWarnings({ "deprecation", "removal" })
class ApacheHttpClient4ExecutorTest {

	private final ApacheHttpClient4Executor cut = new ApacheHttpClient4Executor(
			Mockito.mock(CloseableHttpClient.class));

	@Test
	void execute_rejectsHeaderValueWithLineFeed() {
		assertThatThrownBy(() -> cut.execute(
				URI.create("https://example.com/jwks"), "GET",
				Map.of("x-client_cert", "abc\ndef"), null))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("x-client_cert")
				.hasMessageContaining("CR/LF");
	}

	@Test
	void execute_rejectsHeaderValueWithCarriageReturn() {
		assertThatThrownBy(() -> cut.execute(
				URI.create("https://example.com/jwks"), "GET",
				Map.of("x-client_cert", "abc\rdef"), null))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("x-client_cert")
				.hasMessageContaining("CR/LF");
	}
}
