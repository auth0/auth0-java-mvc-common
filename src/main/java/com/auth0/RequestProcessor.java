package com.auth0;

import com.auth0.client.LoggingOptions;
import com.auth0.client.auth.AuthAPI;
import com.auth0.exception.APIException;
import com.auth0.exception.Auth0Exception;
import com.auth0.exception.IdTokenValidationException;
import com.auth0.exception.PublicKeyProviderException;
import com.auth0.jwt.JWT;
import com.auth0.json.auth.BackChannelTokenResponse;
import com.auth0.jwt.interfaces.Claim;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.json.auth.TokenHolder;
import com.auth0.net.TokenRequest;
import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.UrlJwkProvider;
import com.auth0.net.client.Auth0HttpClient;
import com.auth0.net.client.DefaultHttpClient;
import com.auth0.utils.tokens.IdTokenVerifier;
import com.auth0.utils.tokens.SignatureVerifier;
import org.apache.commons.lang3.Validate;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import static com.auth0.InvalidRequestException.*;

/**
 * Main class to handle the Authorize Redirect request.
 * It will try to parse the parameters looking for tokens or an authorization code to perform a Code Exchange against the Auth0 servers.
 */
class RequestProcessor {

    private static final String KEY_STATE = "state";
    private static final String KEY_ERROR = "error";
    private static final String KEY_ERROR_DESCRIPTION = "error_description";
    private static final String KEY_EXPIRES_IN = "expires_in";
    private static final String KEY_ACCESS_TOKEN = "access_token";
    private static final String KEY_ID_TOKEN = "id_token";
    private static final String KEY_TOKEN_TYPE = "token_type";
    private static final String KEY_CODE = "code";
    private static final String KEY_TOKEN = "token";
    private static final String KEY_RESPONSE_MODE = "response_mode";
    private static final String KEY_FORM_POST = "form_post";
    private static final String KEY_MAX_AGE = "max_age";
    private static final String CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";

    // Upper bound for a valid session_expiry (Unix seconds)
    private static final long MAX_SESSION_EXPIRY_SECONDS = 10_000_000_000L;

    private final DomainProvider domainProvider;
    private final String responseType;
    private final String clientId;
    private final String clientSecret;
    private final JwkProvider jwkProvider;
    private Auth0HttpClient httpClient;

    private final Integer clockSkew;
    private final Integer authenticationMaxAge;
    private final String organization;
    private final String invitation;

    final boolean useLegacySameSiteCookie;
    private final String cookiePath;
    private boolean loggingEnabled = false;
    private boolean telemetryDisabled = false;

    // Cache JwkProviders per domain for MCD support
    private final ConcurrentMap<String, JwkProvider> jwkProviders = new ConcurrentHashMap<>();

    static class Builder {
        private final DomainProvider domainProvider;
        private final String responseType;
        private final String clientId;
        private final String clientSecret;

        private JwkProvider jwkProvider;
        private Auth0HttpClient httpClient;
        private boolean useLegacySameSiteCookie = true;
        private Integer clockSkew;
        private Integer authenticationMaxAge;
        private String organization;
        private String invitation;
        private String cookiePath;

        public Builder(DomainProvider domainProvider,
                String responseType,
                String clientId,
                String clientSecret) {
            this.domainProvider = domainProvider;
            this.responseType = responseType;
            this.clientId = clientId;
            this.clientSecret = clientSecret;
        }

        Builder withJwkProvider(JwkProvider jwkProvider) {
            this.jwkProvider = jwkProvider;
            return this;
        }

        Builder withHttpClient(Auth0HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        public Builder withClockSkew(Integer clockSkew) {
            this.clockSkew = clockSkew;
            return this;
        }

        public Builder withAuthenticationMaxAge(Integer maxAge) {
            this.authenticationMaxAge = maxAge;
            return this;
        }

        Builder withCookiePath(String cookiePath) {
            this.cookiePath = cookiePath;
            return this;
        }

        Builder withLegacySameSiteCookie(boolean useLegacySameSiteCookie) {
            this.useLegacySameSiteCookie = useLegacySameSiteCookie;
            return this;
        }

        Builder withOrganization(String organization) {
            this.organization = organization;
            return this;
        }

        Builder withInvitation(String invitation) {
            this.invitation = invitation;
            return this;
        }

        RequestProcessor build() {
            return new RequestProcessor(domainProvider, responseType, clientId, clientSecret,
                    jwkProvider, httpClient, useLegacySameSiteCookie, clockSkew, authenticationMaxAge,
                    organization, invitation, cookiePath);
        }
    }

    private RequestProcessor(DomainProvider domainProvider, String responseType, String clientId,
            String clientSecret, JwkProvider jwkProvider, Auth0HttpClient httpClient,
            boolean useLegacySameSiteCookie, Integer clockSkew, Integer authenticationMaxAge,
            String organization, String invitation, String cookiePath) {
        this.domainProvider = domainProvider;
        this.responseType = responseType;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.jwkProvider = jwkProvider;
        this.httpClient = httpClient;
        this.useLegacySameSiteCookie = useLegacySameSiteCookie;
        this.clockSkew = clockSkew;
        this.authenticationMaxAge = authenticationMaxAge;
        this.organization = organization;
        this.invitation = invitation;
        this.cookiePath = cookiePath;
    }

    void setLoggingEnabled(boolean enabled) {
        this.loggingEnabled = enabled;
    }

    void doNotSendTelemetry() {
        this.telemetryDisabled = true;
    }

    AuthAPI createClientForDomain(String domain) {
        return AuthAPI.newBuilder(domain, clientId, clientSecret)
                .withHttpClient(getHttpClient())
                .build();
    }

    /**
     * Builds a {@link RenewAuthRequest} to exchange a refresh token for new tokens against the
     * given domain. The domain is supplied explicitly because a refresh can occur outside of an
     * HTTP request (e.g. a background refresh), where the {@link DomainProvider} cannot resolve it.
     *
     * @param refreshToken the refresh token to exchange.
     * @param domain       the Auth0 domain to target.
     * @return a {@link RenewAuthRequest} ready to configure and execute.
     */
    RenewAuthRequest buildRenewAuthRequest(String refreshToken, String domain) {
        AuthAPI client = createClientForDomain(domain);
        String issuer = constructIssuer(domain);
        return new RenewAuthRequest(client, refreshToken, domain, issuer);
    }

    /**
     * Builds a {@link RenewAuthRequest} using the statically configured domain. Only valid when the
     * controller was configured with a fixed domain; when a {@link DomainResolver} is in use there
     * is no fixed domain to target and the domain must be supplied explicitly.
     *
     * @param refreshToken the refresh token to exchange.
     * @return a {@link RenewAuthRequest} ready to configure and execute.
     * @throws IllegalStateException if the controller was configured with a {@link DomainResolver}.
     */
    RenewAuthRequest buildRenewAuthRequest(String refreshToken) {
        if (!(domainProvider instanceof StaticDomainProvider)) {
            throw new IllegalStateException("A domain is required when using a DomainResolver; call renewAuth(refreshToken, domain).");
        }
        return buildRenewAuthRequest(refreshToken, domainProvider.getDomain(null));
    }

    /**
     * Builds a {@link RenewAuthRequest} resolving the domain from the given request via the
     * configured {@link DomainProvider}. Works for both a fixed domain and a {@link DomainResolver}.
     *
     * @param refreshToken the refresh token to exchange.
     * @param request      the current HTTP request, used to resolve the domain.
     * @return a {@link RenewAuthRequest} ready to configure and execute.
     */
    RenewAuthRequest buildRenewAuthRequest(String refreshToken, HttpServletRequest request) {
        return buildRenewAuthRequest(refreshToken, domainProvider.getDomain(request));
    }

    /**
     * Builds a {@link ConnectionTokenRequest} to exchange an Auth0 subject token for an external
     * identity provider's access token (Token Vault) against the given domain. The domain is
     * supplied explicitly because a connection exchange can occur outside of an HTTP request, where
     * the {@link DomainProvider} cannot resolve it.
     *
     * @param connection       the federated connection name (e.g. {@code google-oauth2}).
     * @param subjectToken     the Auth0 token to exchange.
     * @param subjectTokenType the subject-token-type URN describing {@code subjectToken}.
     * @param domain           the Auth0 domain to target.
     * @return a {@link ConnectionTokenRequest} ready to configure and execute.
     */
    ConnectionTokenRequest buildConnectionTokenRequest(
            String connection, String subjectToken, String subjectTokenType, String domain) {
        AuthAPI client = createClientForDomain(domain);
        String issuer = constructIssuer(domain);
        return new ConnectionTokenRequest(client, connection, subjectToken, subjectTokenType, domain, issuer);
    }

    /**
     * Builds a {@link ConnectionTokenRequest} using the statically configured domain. Only valid
     * when the controller was configured with a fixed domain; when a {@link DomainResolver} is in
     * use the domain must be supplied explicitly.
     *
     * @param connection       the federated connection name.
     * @param subjectToken     the Auth0 token to exchange.
     * @param subjectTokenType the subject-token-type URN describing {@code subjectToken}.
     * @return a {@link ConnectionTokenRequest} ready to configure and execute.
     * @throws IllegalStateException if the controller was configured with a {@link DomainResolver}.
     */
    ConnectionTokenRequest buildConnectionTokenRequest(
            String connection, String subjectToken, String subjectTokenType) {
        if (!(domainProvider instanceof StaticDomainProvider)) {
            throw new IllegalStateException("A domain is required when using a DomainResolver; call the getTokenForConnection overload that accepts a domain.");
        }
        return buildConnectionTokenRequest(connection, subjectToken, subjectTokenType, domainProvider.getDomain(null));
    }

    /**
     * Builds a {@link ConnectionTokenRequest} resolving the domain from the given request via the
     * configured {@link DomainProvider}. Works for both a fixed domain and a {@link DomainResolver}.
     *
     * @param connection       the federated connection name.
     * @param subjectToken     the Auth0 token to exchange.
     * @param subjectTokenType the subject-token-type URN describing {@code subjectToken}.
     * @param request          the current HTTP request, used to resolve the domain.
     * @return a {@link ConnectionTokenRequest} ready to configure and execute.
     */
    ConnectionTokenRequest buildConnectionTokenRequest(
            String connection, String subjectToken, String subjectTokenType, HttpServletRequest request) {
        return buildConnectionTokenRequest(connection, subjectToken, subjectTokenType, domainProvider.getDomain(request));
    }

    /**
     * Builds a {@link TokenExchangeRequest} to exchange an external {@code subject_token} for Auth0
     * tokens against the given domain. The domain is supplied explicitly because a token exchange
     * can occur outside of an HTTP request, where the {@link DomainProvider} cannot resolve it.
     *
     * @param subjectToken     the external token to exchange.
     * @param subjectTokenType the (customer-defined) URI describing the subject token.
     * @param domain           the Auth0 domain to target.
     * @param loginSemantics   whether to verify the returned ID token (incl. organization claims).
     * @return a {@link TokenExchangeRequest} ready to configure and execute.
     */
    TokenExchangeRequest buildTokenExchangeRequest(String subjectToken, String subjectTokenType, String domain, boolean loginSemantics) {
        String issuer = constructIssuer(domain);
        return new TokenExchangeRequest(this, subjectToken, subjectTokenType, domain, issuer, loginSemantics, this.organization);
    }

    /**
     * Builds a {@link TokenExchangeRequest} using the statically configured domain. Only valid when
     * the controller was configured with a fixed domain; when a {@link DomainResolver} is in use the
     * domain must be supplied explicitly.
     *
     * @param subjectToken     the external token to exchange.
     * @param subjectTokenType the (customer-defined) URI describing the subject token.
     * @param loginSemantics   whether to verify the returned ID token (incl. organization claims).
     * @return a {@link TokenExchangeRequest} ready to configure and execute.
     * @throws IllegalStateException if the controller was configured with a {@link DomainResolver}.
     */
    TokenExchangeRequest buildTokenExchangeRequest(String subjectToken, String subjectTokenType, boolean loginSemantics) {
        if (!(domainProvider instanceof StaticDomainProvider)) {
            throw new IllegalStateException("A domain is required when using a DomainResolver; call the customTokenExchange overload that accepts a domain.");
        }
        return buildTokenExchangeRequest(subjectToken, subjectTokenType, domainProvider.getDomain(null), loginSemantics);
    }

    /**
     * Builds a {@link BackChannelAuthorizeRequest} to initiate a CIBA backchannel authorization
     * against the given domain. The domain is supplied explicitly because the subsequent poll can
     * occur outside of the initiating HTTP request, and the application must store the domain
     * (alongside the {@code auth_req_id}) to target the same domain when polling.
     *
     * @param scope          the requested scope.
     * @param bindingMessage the human-readable message shown to the user on their device.
     * @param loginHint      the login hint identifying the user, serialized to JSON by the SDK.
     * @param domain         the Auth0 domain to target.
     * @return a {@link BackChannelAuthorizeRequest} ready to configure and execute.
     */
    BackChannelAuthorizeRequest buildBackChannelAuthorizeRequest(String scope, String bindingMessage,
                                                                 java.util.Map<String, Object> loginHint, String domain) {
        AuthAPI client = createClientForDomain(domain);
        String issuer = constructIssuer(domain);
        return new BackChannelAuthorizeRequest(client, scope, bindingMessage, loginHint, domain, issuer);
    }

    /**
     * Builds a {@link BackChannelAuthorizeRequest} using the statically configured domain. Only
     * valid when the controller was configured with a fixed domain.
     *
     * @throws IllegalStateException if the controller was configured with a {@link DomainResolver}.
     */
    BackChannelAuthorizeRequest buildBackChannelAuthorizeRequest(String scope, String bindingMessage,
                                                                 java.util.Map<String, Object> loginHint) {
        if (!(domainProvider instanceof StaticDomainProvider)) {
            throw new IllegalStateException("A domain is required when using a DomainResolver; call the backChannelAuthorize overload that accepts a domain.");
        }
        return buildBackChannelAuthorizeRequest(scope, bindingMessage, loginHint, domainProvider.getDomain(null));
    }

    /**
     * Builds a {@link BackChannelTokenRequest} to poll for the result of a CIBA backchannel
     * authorization against the given domain. The domain is supplied explicitly because polling
     * typically occurs outside of the initiating HTTP request; it must match the domain the
     * {@code auth_req_id} was issued for.
     *
     * @param authReqId the {@code auth_req_id} returned from the authorize step.
     * @param domain    the Auth0 domain to target.
     * @return a {@link BackChannelTokenRequest} ready to execute.
     */
    BackChannelTokenRequest buildBackChannelTokenRequest(String authReqId, String domain) {
        String issuer = constructIssuer(domain);
        return new BackChannelTokenRequest(this, authReqId, domain, issuer);
    }

    /**
     * Builds a {@link BackChannelTokenRequest} using the statically configured domain. Only valid
     * when the controller was configured with a fixed domain.
     *
     * @throws IllegalStateException if the controller was configured with a {@link DomainResolver}.
     */
    BackChannelTokenRequest buildBackChannelTokenRequest(String authReqId) {
        if (!(domainProvider instanceof StaticDomainProvider)) {
            throw new IllegalStateException("A domain is required when using a DomainResolver; call the backChannelPoll overload that accepts a domain.");
        }
        return buildBackChannelTokenRequest(authReqId, domainProvider.getDomain(null));
    }

    /**
     * Polls the Auth0 token endpoint for the result of a CIBA backchannel authentication request.
     * <p>
     * While the user has not yet completed authentication, Auth0 responds with an OAuth error that
     * is surfaced here as a {@link BackChannelAuthorizationException}: {@code authorization_pending}
     * and {@code slow_down} are non-terminal (the caller should keep polling), while
     * {@code expired_token} and {@code access_denied} are terminal. On success the returned ID
     * token is verified (reusing the code-flow verification path, including organization-claim
     * validation when an organization is configured).
     *
     * @throws BackChannelAuthorizationException if Auth0 returned a CIBA poll error.
     * @throws IdentityVerificationException     if the returned ID token fails verification.
     * @throws Auth0Exception                    if the request to the Auth0 server failed.
     */
    Tokens executeBackChannelPoll(String authReqId, String domain, String issuer)
            throws IdentityVerificationException, Auth0Exception {
        BackChannelTokenResponse response;
        try {
            response = createClientForDomain(domain)
                    .getBackChannelLoginStatus(authReqId, CIBA_GRANT_TYPE)
                    .execute()
                    .getBody();
        } catch (APIException e) {
            // Translate the OAuth poll error codes into a typed exception so callers can drive
            // their polling loop (pending/slow_down = keep polling; expired/denied = stop).
            throw new BackChannelAuthorizationException(e.getError(), e.getDescription(), e);
        }

        if (response.getIdToken() == null) {
            // CIBA establishes a user session, so an ID token is required on success.
            throw new InvalidRequestException(MISSING_ID_TOKEN, "ID Token is missing from the CIBA token response.");
        }
        try {
            verifyIdToken(response.getIdToken(), issuer, domain, null, organization);
        } catch (IdTokenValidationException e) {
            throw new IdentityVerificationException(JWT_VERIFICATION_ERROR, "An error occurred while trying to verify the ID Token.", e);
        }

        return new Tokens(response.getAccessToken(), response.getIdToken(), null,
                "Bearer", response.getExpiresIn(), response.getScope(), domain, issuer);
    }

    /**
     * Performs the Custom Token Exchange grant against Auth0 and returns the resulting tokens.
     * <p>
     * The request is built via {@link AuthAPI#exchangeToken(String, String)} (RFC 8693 token-exchange
     * grant), which also applies client authentication. When {@code loginSemantics} is true the
     * returned ID token is verified (reusing the code-flow verification path, including
     * organization-claim validation).
     *
     * @throws IdentityVerificationException if the returned ID token fails verification.
     * @throws Auth0Exception                if the request to the Auth0 server failed.
     */
    Tokens executeCustomTokenExchange(String subjectToken, String subjectTokenType, String audience,
                                      String scope, String organization, String domain, String issuer,
                                      boolean loginSemantics) throws IdentityVerificationException, Auth0Exception {
        TokenRequest request = createClientForDomain(domain).exchangeToken(subjectToken, subjectTokenType);

        if (audience != null) {
            request.setAudience(audience);
        }
        if (scope != null) {
            request.setScope(scope);
        }
        if (organization != null) {
            request.addParameter("organization", organization);
        }

        TokenHolder holder = request.execute().getBody();

        if (holder.getIdToken() == null) {
            // The login path establishes a user session, so an ID token is required.
            if (loginSemantics) {
                throw new InvalidRequestException(MISSING_ID_TOKEN, "ID Token is missing from the token exchange response.");
            }
        } else if (loginSemantics || organization != null) {
            // Verify the returned ID token on the login path; also verify (for org_id/org_name claim
            // validation) on the utility path whenever an organization is in play.
            try {
                verifyIdToken(holder.getIdToken(), issuer, domain, null, organization);
            } catch (IdTokenValidationException e) {
                throw new IdentityVerificationException(JWT_VERIFICATION_ERROR, "An error occurred while trying to verify the ID Token.", e);
            }
        }

        return new Tokens(holder.getAccessToken(), holder.getIdToken(), holder.getRefreshToken(),
                holder.getTokenType(), holder.getExpiresIn(), holder.getScope(), domain, issuer);
    }

    private Auth0HttpClient getHttpClient() {
        if (this.httpClient == null) {
            DefaultHttpClient.Builder httpBuilder = DefaultHttpClient.newBuilder()
                    .telemetryEnabled(!telemetryDisabled);
            if (loggingEnabled) {
                httpBuilder.withLogging(new LoggingOptions(LoggingOptions.LogLevel.BODY));
            }
            this.httpClient = httpBuilder.build();
        }
        return this.httpClient;
    }

    /**
     * Pre builds an Auth0 Authorize Url with the given redirect URI, state and nonce parameters.
     *
     * @param request     the HTTP request.
     * @param response    the HTTP response, used to set state and nonce as cookies.
     * @param redirectUri the url to call with the authentication result.
     * @param state       a valid state value.
     * @param nonce       the nonce value that will be used if the response type contains 'id_token'. Can be null.
     * @return the authorize url builder to continue any further parameter customization.
     */
    AuthorizeUrl buildAuthorizeUrl(HttpServletRequest request, HttpServletResponse response, String redirectUri,
                                   String state, String nonce) {

        String originDomain = domainProvider.getDomain(request);
        AuthAPI client = createClientForDomain(originDomain);

        AuthorizeUrl creator = new AuthorizeUrl(client, response, redirectUri, responseType)
                .withState(state);

        if (this.organization != null) {
            creator.withOrganization(organization);
        }
        if (this.invitation != null) {
            creator.withInvitation(invitation);
        }
        if (this.cookiePath != null) {
            creator.withCookiePath(this.cookiePath);
        }

        creator.withLegacySameSiteCookie(useLegacySameSiteCookie);
        creator.withOriginDomain(originDomain, clientSecret);

        return getAuthorizeUrl(nonce, creator);
    }

    /**
     * Entrypoint for HTTP request
     * <p>
     * 1). Responsible for validating the request.
     * 2). Exchanging the authorization code received with this HTTP request for Auth0 tokens.
     * 3). Validating the ID Token.
     * 4). Clearing the stored state, nonce and max_age values.
     * 5). Handling success and any failure outcomes.
     *
     * @throws IdentityVerificationException if an error occurred while processing the request
     */
    Tokens process(HttpServletRequest request, HttpServletResponse response) throws IdentityVerificationException {
        // Read (and so delete) every transient cookie of this transaction before validating anything,
        // so that no exit path (an error callback, a state mismatch, a failed exchange) leaves them behind.
        String stateFromRequest = request.getParameter(KEY_STATE);
        String cookieState = TransientCookieStore.getState(request, response, cookiePath);
        String nonce = TransientCookieStore.getNonce(request, response, stateFromRequest, cookiePath);
        String codeVerifier = TransientCookieStore.getCodeVerifier(request, response, stateFromRequest, clientSecret, cookiePath);
        // origin_domain is HMAC-signed and bound to this transaction's state. If the cookie was
        // tampered with or replayed from a different transaction, this returns null.
        String originDomain = stateFromRequest == null ? null
                : TransientCookieStore.getSignedOriginDomain(request, response, stateFromRequest, clientSecret, cookiePath);

        assertNoError(request);
        assertValidState(stateFromRequest, cookieState);

        // Fallback if cookie was not set (e.g., single-domain setup without MCD)
        if (originDomain == null) {
            originDomain = domainProvider.getDomain(request);
        }

        // Always derive the issuer from the verified domain — never from a cookie
        String originIssuer = constructIssuer(originDomain);

        Tokens frontChannelTokens = getFrontChannelTokens(request, originDomain, originIssuer);
        List<String> responseTypeList = getResponseType();

        if (responseTypeList.contains(KEY_ID_TOKEN) && frontChannelTokens.getIdToken() == null) {
            throw new InvalidRequestException(MISSING_ID_TOKEN, "ID Token is missing from the response.");
        }
        if (responseTypeList.contains(KEY_TOKEN) && frontChannelTokens.getAccessToken() == null) {
            throw new InvalidRequestException(MISSING_ACCESS_TOKEN, "Access Token is missing from the response.");
        }

        return getVerifiedTokens(request, frontChannelTokens, responseTypeList, originDomain, originIssuer, nonce, codeVerifier);
    }

    static boolean requiresFormPostResponseMode(List<String> responseType) {
        return responseType != null &&
                (responseType.contains(KEY_TOKEN) || responseType.contains(KEY_ID_TOKEN));
    }

    /**
     * Obtains code request tokens (if using Code flow) and validates the ID token.
     * @param request the HTTP request
     * @param frontChannelTokens the tokens obtained from the front channel
     * @param responseTypeList the response types
     * @return a Tokens object that wraps the values obtained from the front-channel and/or the code request response.
     * @throws IdentityVerificationException
     */
    private Tokens getVerifiedTokens(HttpServletRequest request, Tokens frontChannelTokens, List<String> responseTypeList, String originDomain, String originIssuer, String nonce, String codeVerifier)
            throws IdentityVerificationException {

        String authorizationCode = request.getParameter(KEY_CODE);
        Tokens codeExchangeTokens = null;

        if (responseTypeList.contains(KEY_CODE)) {
            if (authorizationCode == null) {
                throw new InvalidRequestException(MISSING_AUTHORIZATION_CODE, "The authorization code is missing from the response.");
            }
            if (codeVerifier == null) {
                throw new InvalidRequestException(MISSING_CODE_VERIFIER, "No valid PKCE code verifier was found for this transaction. Check that cookies are not being removed on the server.");
            }
        }

        try {
            if (responseTypeList.contains(KEY_ID_TOKEN)) {
                // Implicit/Hybrid flow: must verify front-channel ID Token first.
                verifyIdToken(frontChannelTokens.getIdToken(), originIssuer, originDomain, nonce);
            }
            if (responseTypeList.contains(KEY_CODE)) {
                // Code/Hybrid flow
                String redirectUri = request.getRequestURL().toString();
                codeExchangeTokens = exchangeCodeForTokens(authorizationCode, codeVerifier, redirectUri, originDomain);
                if (!responseTypeList.contains(KEY_ID_TOKEN)) {
                    // If we already verified the front-channel token, don't verify it again.
                    String idTokenFromCodeExchange = codeExchangeTokens.getIdToken();
                    if (idTokenFromCodeExchange != null) {
                        verifyIdToken(idTokenFromCodeExchange, originIssuer, originDomain, nonce);
                    }
                }
            }
        } catch (IdTokenValidationException e) {
            throw new IdentityVerificationException(JWT_VERIFICATION_ERROR, "An error occurred while trying to verify the ID Token.", e);
        } catch (Auth0Exception e) {
            throw new IdentityVerificationException(API_ERROR, "An error occurred while exchanging the authorization code.", e);
        }
        // Keep the front-channel ID Token and the code-exchange Access Token.
        Tokens tokens = mergeTokens(frontChannelTokens, codeExchangeTokens);
        return withSessionExpiry(tokens);
    }

    /**
     * Reads the IPSIE {@code session_expiry} claim from the verified ID token and stamps it onto
     * the returned {@link Tokens} so the application can persist it and enforce the upstream IdP
     * session ceiling on subsequent reads.
     * <p>
     * The claim is an integer Unix timestamp (seconds since epoch). When it is absent the tokens
     * are returned unchanged (no ceiling). The value is developer-controlled (it may be stamped by a
     * Post-Login Action), so it is validated rather than trusted: a non-numeric value, or one large
     * enough to be milliseconds-since-epoch ({@code >= 10_000_000_000}), is treated as "no ceiling"
     * rather than silently disabling enforcement with a date thousands of years out. As a lockout
     * guard, if the ceiling is already in the past relative to the token's {@code iat}, the login is
     * rejected rather than producing an already-expired session.
     *
     * @param tokens the merged tokens whose ID token is inspected.
     * @return the same tokens augmented with {@code sessionExpiresAt}, or {@code tokens} unchanged
     * when no usable {@code session_expiry} claim is present.
     * @throws IdentityVerificationException if {@code session_expiry <= iat + leeway}.
     */
    private Tokens withSessionExpiry(Tokens tokens) throws IdentityVerificationException {
        String idToken = tokens.getIdToken();
        Long sessionExpiresAt = parseSessionExpiry(idToken);
        if (sessionExpiresAt == null) {
            return tokens;
        }

        // Applies the same leeway as Tokens#isSessionExpired so a ceiling that just clears login isn't immediately bounced by the very next read.
        Date issuedAt = JWT.decode(idToken).getIssuedAt();
        long referenceSeconds = issuedAt != null
                ? Math.floorDiv(issuedAt.getTime(), 1000L)
                : Math.floorDiv(System.currentTimeMillis(), 1000L);
        if (sessionExpiresAt <= referenceSeconds + Tokens.DEFAULT_SESSION_EXPIRY_LEEWAY) {
            throw new IdentityVerificationException(SESSION_EXPIRY_IN_PAST_ERROR,
                    "The session_expiry claim is within the expiry leeway of the token's issued-at time; the session is already expired.");
        }

        return new Tokens(tokens.getAccessToken(), tokens.getIdToken(), tokens.getRefreshToken(),
                tokens.getType(), tokens.getExpiresIn(), tokens.getScope(), tokens.getDomain(), tokens.getIssuer(), sessionExpiresAt);
    }

    /**
     * Reads and validates the IPSIE {@code session_expiry} claim from an ID token, returning the
     * ceiling as a Unix timestamp in seconds, or {@code null} when there is no usable ceiling.
     * <p>
     * A {@code null} ID token, an absent/null/non-numeric claim, a non-positive value
     * ({@code <= 0}), or a value large enough to be milliseconds-since-epoch
     * ({@code >= 10_000_000_000}) all yield {@code null} (meaning "no ceiling") rather than an
     * exception, so a malformed or nonsensical value fails open instead of locking the user out, and
     * absence is never mistaken for an expired session. The lockout guard (rejecting a valid ceiling
     * already in the past at login) is applied separately by the caller, since it only applies to the
     * login path.
     *
     * @param idToken the ID token to inspect, or {@code null}.
     * @return the validated {@code session_expiry} in seconds since epoch, or {@code null}.
     */
    static Long parseSessionExpiry(String idToken) {
        if (idToken == null) {
            return null;
        }
        Claim sessionExpiryClaim = JWT.decode(idToken).getClaim("session_expiry");
        if (sessionExpiryClaim.isMissing() || sessionExpiryClaim.isNull()) {
            return null;
        }
        Long sessionExpiresAt = sessionExpiryClaim.asLong();
        if (sessionExpiresAt == null) {
            // Present but not a numeric value, ignore rather than fail, matching "no ceiling".
            return null;
        }
        // A zero or negative isn't a real ceiling, so we fail open rather than lock the user out.
        if (sessionExpiresAt <= 0) {
            return null;
        }
        // A milliseconds value reads as a far future date and silently turns enforcement off.
        if (sessionExpiresAt >= MAX_SESSION_EXPIRY_SECONDS) {
            return null;
        }
        return sessionExpiresAt;
    }

    /**
     * Verifies an ID token using auth0-java v3's IdTokenVerifier.
     * The signature verification strategy is determined by the token's alg header:
     * - RS256: uses JwkProvider (customer-provided or auto-discovered per domain)
     * - HS256: uses client secret
     */
    private void verifyIdToken(String idToken, String issuer, String domain, String nonce) throws IdTokenValidationException {
        verifyIdToken(idToken, issuer, domain, nonce, organization);
    }

    private void verifyIdToken(String idToken, String issuer, String domain, String nonce, String organization) throws IdTokenValidationException {
        SignatureVerifier sigVerifier = buildSignatureVerifier(idToken, domain);

        IdTokenVerifier.Builder verifierBuilder = IdTokenVerifier.init(issuer, clientId, sigVerifier);

        if (clockSkew != null) {
            verifierBuilder.withLeeway(clockSkew);
        }
        if (organization != null) {
            verifierBuilder.withOrganization(organization);
        }

        IdTokenVerifier verifier = verifierBuilder.build();
        verifier.verify(idToken, nonce, authenticationMaxAge);
    }

    /**
     * Builds the appropriate SignatureVerifier based on the token's algorithm header.
     * - If alg is HS256: use client secret
     * - If alg is RS256: use JwkProvider (customer-provided or auto-discovered from domain)
     */
    private SignatureVerifier buildSignatureVerifier(String idToken, String domain) {
        String algorithm = JWT.decode(idToken).getAlgorithm();

        if ("HS256".equals(algorithm)) {
            return SignatureVerifier.forHS256(clientSecret);
        }

        // RS256 (default): use JwkProvider
        JwkProvider provider = getJwkProvider(domain);
        return SignatureVerifier.forRS256(keyId -> {
            try {
                Jwk jwk = provider.get(keyId);
                return (RSAPublicKey) jwk.getPublicKey();
            } catch (JwkException e) {
                throw new PublicKeyProviderException("Failed to get public key for key ID: " + keyId, e);
            }
        });
    }

    /**
     * Gets the JwkProvider for the given domain. If the customer provided one, it is used.
     * Otherwise, a UrlJwkProvider is auto-created and cached per domain.
     */
    private JwkProvider getJwkProvider(String domain) {
        if (jwkProvider != null) {
            return jwkProvider;
        }
        return jwkProviders.computeIfAbsent(domain, d -> new UrlJwkProvider(d));
    }

    List<String> getResponseType() {
        return Arrays.asList(responseType.split(" "));
    }

    private AuthorizeUrl getAuthorizeUrl(String nonce, AuthorizeUrl creator) {
        List<String> responseTypeList = getResponseType();
        if (responseTypeList.contains(KEY_ID_TOKEN) && nonce != null) {
            creator.withNonce(nonce);
        }
        if (responseTypeList.contains(KEY_CODE)) {
            creator.withCodeVerifier(PkceUtils.generateCodeVerifier());
        }
        if (requiresFormPostResponseMode(responseTypeList)) {
            creator.withParameter(KEY_RESPONSE_MODE, KEY_FORM_POST);
        }
        if (authenticationMaxAge != null) {
            creator.withParameter(KEY_MAX_AGE, authenticationMaxAge.toString());
        }
        return creator;
    }

    /**
     * Extract the tokens from the request parameters, present when using the Implicit or Hybrid Grant.
     *
     * @param request the request
     * @param originDomain the domain that issued these tokens
     * @param originIssuer the issuer that issued these tokens
     * @return a new instance of Tokens wrapping the values present in the request parameters.
     */
    private Tokens getFrontChannelTokens(HttpServletRequest request, String originDomain, String originIssuer) {
        Long expiresIn = request.getParameter(KEY_EXPIRES_IN) == null ? null : Long.parseLong(request.getParameter(KEY_EXPIRES_IN));
        return new Tokens(request.getParameter(KEY_ACCESS_TOKEN), request.getParameter(KEY_ID_TOKEN), null, request.getParameter(KEY_TOKEN_TYPE), expiresIn, originDomain, originIssuer);
    }

    /**
     * Checks for the presence of an error in the request parameters
     *
     * @param request the request
     * @throws InvalidRequestException if the request contains an error
     */
    private void assertNoError(HttpServletRequest request) throws InvalidRequestException {
        String error = request.getParameter(KEY_ERROR);
        if (error != null) {
            String errorDescription = request.getParameter(KEY_ERROR_DESCRIPTION);
            throw new InvalidRequestException(error, errorDescription);
        }
    }

    /**
     * Checks whether the state received in the request parameters is the same as the one in the state cookie
     * for this request.
     *
     * @param stateFromRequest the state parameter of the callback request
     * @param cookieState      the state read from this transaction's state cookie
     * @return the validated state
     * @throws InvalidRequestException if the request contains a different state from the expected one
     */
    private String assertValidState(String stateFromRequest, String cookieState) throws InvalidRequestException {
        if (stateFromRequest == null) {
            throw new InvalidRequestException(INVALID_STATE_ERROR, "The received state doesn't match the expected one. No state parameter was found on the authorization response.");
        }

        if (cookieState == null) {
            throw new InvalidRequestException(INVALID_STATE_ERROR, "The received state doesn't match the expected one. No state cookie found. Check that cookies are not being removed on the server.");
        }

        if (!cookieState.equals(stateFromRequest)) {
            throw new InvalidRequestException(INVALID_STATE_ERROR, "The received state doesn't match the expected one.");
        }

        return stateFromRequest;
    }

    /**
     * Calls the Auth0 Authentication API to perform a Code Exchange with PKCE.
     *
     * @param authorizationCode the code received on the login response.
     * @param codeVerifier      the PKCE code verifier stored for this transaction.
     * @param redirectUri       the redirect uri used on login request.
     * @return a new instance of {@link Tokens} with the received credentials.
     * @throws Auth0Exception if the request to the Auth0 server failed.
     * @see AuthAPI#exchangeCodeWithVerifier(String, String, String)
     */
    private Tokens exchangeCodeForTokens(String authorizationCode, String codeVerifier, String redirectUri, String originDomain) throws Auth0Exception {
        AuthAPI client = createClientForDomain(originDomain);
        TokenHolder holder = client
                .exchangeCodeWithVerifier(authorizationCode, codeVerifier, redirectUri)
                .execute()
                .getBody();
        String originIssuer = constructIssuer(originDomain);
        return new Tokens(holder.getAccessToken(), holder.getIdToken(), holder.getRefreshToken(), holder.getTokenType(), holder.getExpiresIn(), holder.getScope(), originDomain, originIssuer);
    }

    /**
     * Used to keep the best version of each token.
     * It will prioritize the ID Token received in the front-channel, and the Access Token received in the code exchange request.
     *
     * @param frontChannelTokens the front-channel obtained tokens.
     * @param codeExchangeTokens the code-exchange obtained tokens.
     * @return a merged version of Tokens using the best tokens when possible.
     */
    private Tokens mergeTokens(Tokens frontChannelTokens, Tokens codeExchangeTokens) {
        if (codeExchangeTokens == null) {
            return frontChannelTokens;
        }

        // Prefer access token from the code exchange
        String accessToken;
        String type;
        Long expiresIn;
        String scope;

        if (codeExchangeTokens.getAccessToken() != null) {
            accessToken = codeExchangeTokens.getAccessToken();
            type = codeExchangeTokens.getType();
            expiresIn = codeExchangeTokens.getExpiresIn();
            scope = codeExchangeTokens.getScope();
        } else {
            accessToken = frontChannelTokens.getAccessToken();
            type = frontChannelTokens.getType();
            expiresIn = frontChannelTokens.getExpiresIn();
            scope = frontChannelTokens.getScope();
        }

        // Prefer ID token from the front-channel
        String idToken = frontChannelTokens.getIdToken() != null ? frontChannelTokens.getIdToken() : codeExchangeTokens.getIdToken();

        // Refresh token only available from the code exchange
        String refreshToken = codeExchangeTokens.getRefreshToken();

        // Preserve domain and issuer from either token set (they should be the same)
        String domain = frontChannelTokens.getDomain() != null ? frontChannelTokens.getDomain()
                : codeExchangeTokens.getDomain();
        String issuer = frontChannelTokens.getIssuer() != null ? frontChannelTokens.getIssuer()
                : codeExchangeTokens.getIssuer();

        return new Tokens(accessToken, idToken, refreshToken, type, expiresIn, scope, domain, issuer);
    }

    private String constructIssuer(String domain) {
        if (!domain.startsWith("http://") && !domain.startsWith("https://")) {
            domain = "https://" + domain;
        }
        if (!domain.endsWith("/")) {
            domain = domain + "/";
        }
        return domain;
    }

}