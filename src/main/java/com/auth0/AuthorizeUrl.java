package com.auth0;

import com.auth0.client.auth.AuthAPI;
import com.auth0.client.auth.AuthorizeUrlBuilder;
import com.auth0.exception.Auth0Exception;
import com.auth0.json.auth.PushedAuthorizationResponse;

import jakarta.servlet.http.HttpServletResponse;
import java.util.*;

import static com.auth0.IdentityVerificationException.API_ERROR;

/**
 * Class to create and customize an Auth0 Authorize URL.
 * It's not reusable.
 */
@SuppressWarnings({"UnusedReturnValue", "WeakerAccess", "unused", "SameParameterValue"})
public class AuthorizeUrl {

    private static final String SCOPE_OPENID = "openid";

    private HttpServletResponse response;
    private final String responseType;
    private boolean useLegacySameSiteCookie = true;
    private boolean setSecureCookie = false;
    private String nonce;
    private String codeVerifier;
    private String state;
    private final AuthAPI authAPI;
    private String cookiePath;
    private String originDomain;
    private String clientSecret;

    private boolean used;
    private Map<String, String> params;
    private final String redirectUri;

    /**
     * Creates a new instance that can be used to build an Auth0 Authorization URL.
     *
     * Stores the state and nonce as cookies when the {@link AuthorizeUrl#build()} method is called,
     * with the appropriate SameSite attribute depending on the responseType.
     *
     * @param client       the Auth0 Authentication API client
     * @param response     the response where the state and nonce will be stored as cookies
     * @param redirectUri  the url to redirect to after authentication
     * @param responseType the response type to use
     */
    AuthorizeUrl(AuthAPI client, HttpServletResponse response, String redirectUri, String responseType) {
        this.response = response;
        this.responseType = responseType;
        this.authAPI = client;
        this.redirectUri = redirectUri;
        this.params = new HashMap<>();
        this.params.put("scope", SCOPE_OPENID);
    }

    /**
     * Sets the organization query string parameter value used to login to an organization.
     *
     * @param organization The ID of the organization to log the user in to.
     * @return the builder instance.
     */
    public AuthorizeUrl withOrganization(String organization) {
        params.put("organization", organization);
        return this;
    }

    /**
     * Sets the invitation query string parameter to join an organization. If using this, you must also specify the
     * organization using {@linkplain AuthorizeUrl#withOrganization(String)}.
     *
     * @param invitation The ID of the invitation to accept. This is available on the URL that is provided when accepting an invitation.
     * @return the builder instance.
     */
    public AuthorizeUrl withInvitation(String invitation) {
        params.put("invitation", invitation);
        return this;
    }

    /**
     * Sets the connection value.
     *
     * @param connection connection to set
     * @return the builder instance
     */
    public AuthorizeUrl withConnection(String connection) {
        params.put("connection", connection);
        return this;
    }

    /**
     * Sets whether cookies used during the authentication flow have the {@code Secure} attribute set or not.
     * By default, cookies will be set with the Secure attribute if the responseType includes {@code id_token} and thus requires
     * the {@code SameSite=None} cookie attribute set. Setting this to false will <strong>not</strong> override this behavior,
     * as clients will reject cookies with {@code SameSite=None} unless the {@code Secure} attribute is set.
     *
     * While not guaranteed by all clients, generally a cookie with the {@code Secure} attribute will be rejected unless
     * served over HTTPS.
     *
     * @param secureCookie whether to always set the Secure attribute on all cookies.
     * @return the builder instance.
     */
    public AuthorizeUrl withSecureCookie(boolean secureCookie) {
        this.setSecureCookie = secureCookie;
        return this;
    }

    /**
     * Sets whether a fallback cookie should be used for clients that do not support "SameSite=None".
     * Only applicable when this instance is created with {@link AuthorizeUrl#AuthorizeUrl(AuthAPI, HttpServletResponse, String, String)}.
     *
     * @param useLegacySameSiteCookie whether or not to set fallback auth cookies for clients that do not support "SameSite=None"
     * @return the builder instance
     */
    AuthorizeUrl withLegacySameSiteCookie(boolean useLegacySameSiteCookie) {
        this.useLegacySameSiteCookie = useLegacySameSiteCookie;
        return this;
    }

    /**
     * Sets the audience value.
     *
     * @param audience audience to set
     * @return the builder instance
     */
    public AuthorizeUrl withAudience(String audience) {
        params.put("audience", audience);
        return this;
    }

    /**
     * Sets the value of the Path cookie attribute
     * @param cookiePath the cookie path to set
     * @return
     */
    AuthorizeUrl withCookiePath(String cookiePath) {
        this.cookiePath = cookiePath;
        return this;
    }

    /**
     * Sets the origin domain and client secret for HMAC-signed origin domain cookie storage.
     * Called internally by RequestProcessor for MCD support.
     */
    AuthorizeUrl withOriginDomain(String originDomain, String clientSecret) {
        this.originDomain = originDomain;
        this.clientSecret = clientSecret;
        return this;
    }

    /**
     * Sets the state value.
     *
     * @param state state to set
     * @return the builder instance
     */
    public AuthorizeUrl withState(String state) {
        this.state = state;
        params.put("state", state);
        return this;
    }

    /**
     * Sets the nonce value.
     *
     * @param nonce nonce to set
     * @return the builder instance
     */
    public AuthorizeUrl withNonce(String nonce) {
        this.nonce = nonce;
        params.put("nonce", nonce);
        return this;
    }

    /**
     * Sets the PKCE code verifier for this transaction. Adds the derived S256 {@code code_challenge} to the
     * request and stores the verifier as an HMAC-signed transient cookie when the URL is built.
     * Called internally by RequestProcessor for authorization code flows.
     *
     * The cookie is signed with the client secret set via {@link #withOriginDomain(String, String)}.
     *
     * @param codeVerifier the code verifier to set
     * @return the builder instance
     */
    AuthorizeUrl withCodeVerifier(String codeVerifier) {
        this.codeVerifier = codeVerifier;
        params.put("code_challenge", PkceUtils.generateCodeChallenge(codeVerifier));
        params.put("code_challenge_method", "S256");
        return this;
    }

    /**
     * Sets the scope value.
     *
     * @param scope scope to set
     * @return the builder instance
     */
    public AuthorizeUrl withScope(String scope) {
        params.put("scope", scope);
        return this;
    }

    /**
     * Sets an additional parameter.
     *
     * @param name  name of the parameter
     * @param value value of the parameter to set
     * @return the builder instance
     */
    public AuthorizeUrl withParameter(String name, String value) {
        if ("state".equals(name) || "nonce".equals(name)) {
            throw new IllegalArgumentException("Please, use the dedicated methods for setting the 'nonce' and 'state' parameters.");
        }
        if ("code_challenge".equals(name) || "code_challenge_method".equals(name)) {
            throw new IllegalArgumentException("PKCE parameters are generated by the SDK and cannot be set manually.");
        }
        if ("response_type".equals(name)) {
            throw new IllegalArgumentException("Response type cannot be changed once set.");
        }
        if ("redirect_uri".equals(name)) {
            throw new IllegalArgumentException("Redirect URI cannot be changed once set.");
        }
        params.put(name, value);
        return this;
    }

    /**
     * Creates a string representation of the URL with the configured parameters.
     * It cannot be called more than once.
     *
     * @return the string URL
     * @throws IllegalStateException if it's called more than once
     */
    public String build() throws IllegalStateException {
        storeTransient();
        AuthorizeUrlBuilder builder = authAPI.authorizeUrl(redirectUri).withResponseType(responseType);
        params.forEach(builder::withParameter);
        return builder.build();
    }

    /**
     * Executes a Pushed Authorization Request (PAR) and uses the {@code request_uri} to
     * construct the authorize URL.
     *
     * @return the authorize URL as a string.
     * @throws InvalidRequestException if there is an error when making the request.
     * @see <a href="https://www.rfc-editor.org/rfc/rfc9126.html">RFC 9126</a>
     */
    public String fromPushedAuthorizationRequest() throws InvalidRequestException {
        storeTransient();

        try {
            PushedAuthorizationResponse pushedAuthResponse = authAPI.pushedAuthorizationRequest(redirectUri, responseType, params).execute().getBody();
            String requestUri = pushedAuthResponse.getRequestURI();
            if (requestUri == null || requestUri.isEmpty()) {
                throw new InvalidRequestException(API_ERROR, "The PAR request returned a missing or empty request_uri value");
            }
            if (pushedAuthResponse.getExpiresIn() == null) {
                throw new InvalidRequestException(API_ERROR, "The PAR request returned a missing expires_in value");
            }
            return authAPI.authorizeUrlWithPAR(pushedAuthResponse.getRequestURI());
        } catch (Auth0Exception e) {
            throw new InvalidRequestException(API_ERROR, e.getMessage(), e);
        }
    }

    private void storeTransient() {
        if (used) {
            throw new IllegalStateException("The AuthorizeUrl instance must not be reused.");
        }
        if (codeVerifier != null && clientSecret == null) {
            throw new IllegalStateException("A client secret is required to sign the PKCE code verifier cookie.");
        }

        SameSite sameSiteValue = containsFormPost() ? SameSite.NONE : SameSite.LAX;

        TransientCookieStore.storeState(response, state, sameSiteValue, useLegacySameSiteCookie, setSecureCookie, cookiePath);
        TransientCookieStore.storeNonce(response, nonce, state, sameSiteValue, useLegacySameSiteCookie, setSecureCookie, cookiePath);
        TransientCookieStore.storeCodeVerifier(response, codeVerifier, state, clientSecret, sameSiteValue, useLegacySameSiteCookie, setSecureCookie, cookiePath);

        // Store HMAC-signed origin domain bound to this transaction's state
        if (originDomain != null && clientSecret != null && state != null) {
            TransientCookieStore.storeSignedOriginDomain(response, originDomain, state,
                    sameSiteValue, cookiePath, setSecureCookie, clientSecret);
        }

        used = true;
    }

    private boolean containsFormPost() {
        String[] splitResponseTypes = responseType.trim().split("\\s+");
        List<String> responseTypes = Collections.unmodifiableList(Arrays.asList(splitResponseTypes));
        return RequestProcessor.requiresFormPostResponseMode(responseTypes);
    }

}
