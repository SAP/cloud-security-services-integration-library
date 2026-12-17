/**
 * SPDX-FileCopyrightText: 2018-2023 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.mtls;

import com.sap.cloud.security.config.ClientCertificate;
import org.junit.jupiter.api.Test;
import com.sap.cloud.security.config.ClientCredentials;
import org.junit.jupiter.api.Test;
import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import java.io.IOException;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Security;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.api.Test;

public class SSLContextFactoryTest {
	SSLContextFactory cut;
	String rsaPrivateKey;
	String rsaPrivateKeyCorrupt;
	String eccPrivateKey;
	String certificates;
	String eccCertificate;

	@BeforeEach
	public void setup() throws IOException {
		cut = SSLContextFactory.getInstance();

		assertThat(cut).isEqualTo(SSLContextFactory.getInstance()); // singleton

		rsaPrivateKey = readFromFile("/privateRSAKey.txt");
		rsaPrivateKeyCorrupt = readFromFile("/privateRSAKeyCorrupt.txt");
		eccPrivateKey = readFromFile("/key-ztis.pem");
		certificates = readFromFile("/certificates.txt");
		eccCertificate = readFromFile("/cert-ztis.pem");
	}

	@Test
	public void create_throwsOnNullValues() {
		assertThatThrownBy(() -> cut.create(null, rsaPrivateKey)).isInstanceOf(IllegalArgumentException.class)
				.hasMessageStartingWith("x509Certificate");

		assertThatThrownBy(() -> cut.create(certificates, null)).isInstanceOf(IllegalArgumentException.class)
				.hasMessageStartingWith("privateKey");

		assertThatThrownBy(() -> cut.create(null)).isInstanceOf(IllegalArgumentException.class)
				.hasMessageStartingWith("clientIdentity");

		assertThatThrownBy(() -> cut.create(new ClientCredentials("clientId", "clientSecret"))).isInstanceOf(
				IllegalArgumentException.class).hasMessageStartingWith("clientIdentity.getCertificate()");

		assertThatThrownBy(() -> cut.create(new ClientCertificate("certificate", null, null))).isInstanceOf(
				IllegalArgumentException.class).hasMessageStartingWith("clientIdentity.getKey()");
	}

	@Test
	public void create_unsupportedKey() {
		assertThatThrownBy(() -> cut.create(certificates, rsaPrivateKeyCorrupt)).isInstanceOf(
						GeneralSecurityException.class)
				.hasMessageStartingWith("Exception during parsing DER encoded private key");
	}

	@Test
	public void create() throws GeneralSecurityException, IOException {
		assertThat(cut.create(certificates, rsaPrivateKey)).isNotNull();
		assertThat(cut.create(eccCertificate, eccPrivateKey)).isNotNull();
	}

	@Test
	public void create_initializesTrustManagerAndKeyManager() throws GeneralSecurityException, IOException {
		SSLContext sslContext = cut.create(certificates, rsaPrivateKey);

		// SSLEngine creation triggers internal initialization of the trust/key managers and would
		// fail with "No X509TrustManager implementation available" if the SSLContext was initialized
		// without a working TrustManager.
		SSLEngine engine = sslContext.createSSLEngine();
		assertThat(engine).isNotNull();
	}

	@Test
	public void createKeyStore() throws GeneralSecurityException, IOException {
		assertThat(cut.createKeyStore(new ClientCertificate(certificates, rsaPrivateKey, null))).isNotNull();
		assertThat(cut.createKeyStore(new ClientCertificate(eccCertificate, eccPrivateKey, null))).isNotNull();
	}

	@Test
	public void createKeyStore_usesJvmDefaultType() throws GeneralSecurityException, IOException {
		KeyStore keyStore = cut.createKeyStore(new ClientCertificate(certificates, rsaPrivateKey, null));

		assertThat(keyStore.getType()).isEqualToIgnoringCase(KeyStore.getDefaultType());
	}

	@Test
	public void createKeyStore_usesConfiguredTypeWithoutFallback() throws GeneralSecurityException, IOException {
		try {
			System.setProperty(SSLContextFactory.KEYSTORE_TYPE_PROPERTY, "JKS");
			assertThat(cut.createKeyStore(new ClientCertificate(eccCertificate, eccPrivateKey, null)).getType())
					.isEqualToIgnoringCase("JKS");

			System.setProperty(SSLContextFactory.KEYSTORE_TYPE_PROPERTY, "NoSuchType");
			assertThatThrownBy(() -> cut.createKeyStore(new ClientCertificate(certificates, rsaPrivateKey, null)))
					.isInstanceOf(KeyStoreException.class);
		} finally {
			System.clearProperty(SSLContextFactory.KEYSTORE_TYPE_PROPERTY);
		}
	}

	@Test
	public void createKeyStore_fallsBackToPkcs12WhenDefaultTypeIsUnusable()
			throws GeneralSecurityException, IOException {
		String originalDefaultType = Security.getProperty("keystore.type");
		try {
			Security.setProperty("keystore.type", "NoSuchType");

			KeyStore keyStore = cut.createKeyStore(new ClientCertificate(certificates, rsaPrivateKey, null));

			assertThat(keyStore.getType()).isEqualToIgnoringCase("PKCS12");
			assertThat(keyStore.isKeyEntry("key-alias")).isTrue();
		} finally {
			Security.setProperty("keystore.type", originalDefaultType);
		}
	}

	@Test
	public void createKeyStore_throwsOnNullValues() {
		assertThatThrownBy(() -> cut.createKeyStore(new ClientCredentials("clientId", "clientSecret"))).isInstanceOf(
				IllegalArgumentException.class).hasMessageStartingWith("clientIdentity.getCertificate()");

		assertThatThrownBy(() -> cut.createKeyStore(new ClientCertificate("certificate", null, null))).isInstanceOf(
				IllegalArgumentException.class).hasMessageStartingWith("clientIdentity.getKey()");
	}

	private String readFromFile(String file) throws IOException {
		return IOUtils.resourceToString(file, StandardCharsets.UTF_8);
	}

}
