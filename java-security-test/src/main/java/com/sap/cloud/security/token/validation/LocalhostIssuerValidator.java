package com.sap.cloud.security.token.validation;

/**
 * LocalhostIssuerValidator brings backward-compatibility for test credentials in consumer applications written before
 * 2.17.0 that are used to validate java-security-test tokens. This is necessary for successful validation of localhost
 * issuers that include a port when 'localhost' is defined as trusted domain without port in the service credentials.
 * This class MUST NOT be loaded outside test scope and MUST be the ONLY implementation of {@link TestIssuerValidator}.
 */
public class LocalhostIssuerValidator implements TestIssuerValidator {

	@Override
	public boolean isValidIssuer(String issuer) {
		return isLocalhostIssuer(issuer, "http://") || isLocalhostIssuer(issuer, "https://");
	}

	/**
	 * Accepts only issuers whose host is exactly {@code localhost}, optionally followed by a port
	 * ({@code localhost:1234}) or a path ({@code localhost/...}). A bare
	 * {@code startsWith(scheme + "localhost")} would also accept hosts such as
	 * {@code localhost.example.com} (an improper-prefix comparison, CWE-697), so the character
	 * immediately after {@code localhost} must be end-of-string, ':' (port) or '/' (path).
	 */
	private static boolean isLocalhostIssuer(String issuer, String scheme) {
		if (issuer == null || !issuer.startsWith(scheme)) {
			return false;
		}
		String rest = issuer.substring(scheme.length());
		return rest.equals("localhost")
				|| rest.startsWith("localhost:")
				|| rest.startsWith("localhost/");
	}
}
