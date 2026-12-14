package com.auth0;

/**
 * Represents an error occurred while executing a request against the Auth0 Authentication API
 */
@SuppressWarnings("WeakerAccess")
public class InvalidRequestException extends IdentityVerificationException {
    static final String INVALID_STATE_ERROR = "a0.invalid_state";
    static final String MISSING_ID_TOKEN = "a0.missing_id_token";
    static final String MISSING_ACCESS_TOKEN = "a0.missing_access_token";
    static final String MISSING_CODE_VERIFIER = "a0.missing_code_verifier";
    static final String MISSING_AUTHORIZATION_CODE = "a0.missing_authorization_code";
    static final String DEFAULT_DESCRIPTION = "The request contains an error";

    InvalidRequestException(String code, String description) {
        this(code, description, null);
    }

    InvalidRequestException(String code, String description, Throwable cause) {
        super(code, description != null ? description : DEFAULT_DESCRIPTION, cause);
    }

}
