package com.auth0;

/**
 * Represents an error that occurred while verifying an authentication response.
 */
@SuppressWarnings("WeakerAccess")
public class IdentityVerificationException extends Exception {

    static final String API_ERROR = "a0.api_error";
    static final String JWT_MISSING_PUBLIC_KEY_ERROR = "a0.missing_jwt_public_key_error";
    static final String JWT_VERIFICATION_ERROR = "a0.invalid_jwt_error";
    private final String code;

    IdentityVerificationException(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    /**
     * Getter for the code of the error.
     *
     * @return the error code.
     */
    public String getCode() {
        return code;
    }

    /**
     * Whether the error was caused by a call to the Auth0 API.
     *
     * @return true if the error code is {@code a0.api_error}, false otherwise.
     */
    public boolean isAPIError() {
        return API_ERROR.equals(code);
    }

    /**
     * Whether the error was caused by the verification of the ID token.
     *
     * @return true if the error code is {@code a0.invalid_jwt_error} or {@code a0.missing_jwt_public_key_error},
     *         false otherwise.
     */
    public boolean isJWTError() {
        return JWT_MISSING_PUBLIC_KEY_ERROR.equals(code) || JWT_VERIFICATION_ERROR.equals(code);
    }
}
