package com.auth0;

import org.apache.commons.codec.binary.Base64;
import org.apache.commons.lang3.Validate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Generates PKCE (RFC 7636) code verifiers and S256 code challenges.
 */
final class PkceUtils {

    private PkceUtils() {}

    /**
     * Generates a new code verifier: 32 random bytes, base64url-encoded without padding (43 characters).
     *
     * @return a new code verifier.
     */
    static String generateCodeVerifier() {
        return StorageUtils.secureRandomString();
    }

    /**
     * Derives the S256 code challenge for the given verifier: {@code BASE64URL(SHA256(ASCII(verifier)))}.
     *
     * @param codeVerifier the code verifier.
     * @return the code challenge.
     */
    static String generateCodeChallenge(String codeVerifier) {
        Validate.isTrue(codeVerifier != null, "codeVerifier must not be null");
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.encodeBase64URLSafeString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }
}
