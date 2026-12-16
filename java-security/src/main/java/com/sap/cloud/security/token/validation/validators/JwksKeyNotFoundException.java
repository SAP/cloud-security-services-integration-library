/**
 * SPDX-FileCopyrightText: 2018-2026 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.sap.cloud.security.token.validation.validators;

/**
 * Signals that the JWKS was retrieved successfully but does not contain the requested key. Unlike a retrieval failure,
 * this is an authoritative answer of the identity service.
 */
final class JwksKeyNotFoundException extends IllegalArgumentException {

	JwksKeyNotFoundException(String message) {
		super(message);
	}
}
