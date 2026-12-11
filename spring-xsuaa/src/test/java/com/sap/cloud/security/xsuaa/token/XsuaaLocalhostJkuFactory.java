package com.sap.cloud.security.xsuaa.token;

import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.sap.cloud.security.token.TokenHeader;
import com.sap.cloud.security.token.validation.XsuaaJkuFactory;

import java.net.URI;
import java.text.ParseException;

public class XsuaaLocalhostJkuFactory implements XsuaaJkuFactory {

	@Override
	public String create(String token) {
		String tokenJku;
		try {
			JWT jwt = JWTParser.parse(token);
			tokenJku = (String) jwt.getHeader().toJSONObject().get(TokenHeader.JWKS_URL);
		} catch (ParseException e) {
			throw new RuntimeException(e);
		}

		if (isLocalhostUrl(tokenJku)) {
			return tokenJku;
		}

		throw new IllegalArgumentException("JKU is not trusted because it does not target localhost.");
	}

	private static boolean isLocalhostUrl(String value) {
		if (value == null) {
			return false;
		}
		try {
			URI uri = URI.create(value);
			return ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
					&& uri.getRawUserInfo() == null
					&& uri.getRawFragment() == null
					&& ("localhost".equalsIgnoreCase(uri.getHost()) || "127.0.0.1".equals(uri.getHost()));
		} catch (IllegalArgumentException e) {
			return false;
		}
	}
}