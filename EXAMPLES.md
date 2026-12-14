# Examples using auth0-java-mvc-common

- [Including additional authorization parameters](#including-additional-authorization-parameters)
- [Organizations](#organizations)
- [Multiple Custom Domains (MCD) Support](#multiple-custom-domains-support)
- [Refresh Token Grant (MRRT)](#refresh-token-grant-mrrt)
- [Custom Token Exchange (CTE)](#custom-token-exchange-cte)
- [Client-Initiated Backchannel Authentication (CIBA)](#client-initiated-backchannel-authentication-ciba)
- [Allowing clock skew for token validation](#allow-a-clock-skew-for-token-validation)
- [PKCE](#pkce)
- [Changing the OAuth response_type](#changing-the-oauth-response_type)
- [HTTP logging](#http-logging)
- [IPSIE session_expiry (upstream IdP session ceiling)](#ipsie-session_expiry-upstream-idp-session-ceiling)

## Including additional authorization parameters

Parameters to send on the authorization request can be specified when configuring the authorization URL`:

```java
String authorizeUrl = authController.buildAuthorizeUrl(request, response, "YOUR-REDIRECT-URL")
    .withAudience("https://myapi.me.auth0.com")
    .withScope("openid create:photos read:photos")
    .withParameter("name", "value")
    .build();
```

## Organizations

[Organizations](https://auth0.com/docs/organizations) is a set of features that provide better support for developers who build and maintain SaaS and Business-to-Business (B2B) applications.

Note that Organizations is currently only available to customers on our Enterprise and Startup subscription plans.

### Log in to an organization

Log in to an organization by using `withOrganization()` when configuring the `AuthenticationController`, passing either the organization ID or organization name:

```java
AuthenticationController controller = AuthenticationController.newBuilder("YOUR-AUTH0-DOMAIN", "YOUR-CLIENT-ID", "YOUR-CLIENT-SECRET")
        .withOrganization("{ORG_ID}")
        .build();
```

When logging into an organization, this library will validate that the `org_id` or `org_name` claim of the ID Token matches the value configured.

If no organization parameter was given to the authorization endpoint, but an `org_id` or `org_name` claim is present in the ID Token, then the claim should be validated by the application to ensure that the value received is expected or known.

Normally, validating the issuer would be enough to ensure that the token was issued by Auth0, and this check is performed by this SDK.
In the case of organizations, additional checks may be required so that the organization within an Auth0 tenant is expected.

In particular, the `org_id` or `org_name` claim should be checked to ensure it is a value that is already known to the application.
This could be validated against a known list of organizations, or perhaps checked in conjunction with the current request URL (e.g., the sub-domain may hint at what organization should be used to validate the ID Token).

If the claim cannot be validated, then the application should deem the token invalid.
The following example demonstrates this, using the [java-jwt](https://github.com/auth0/java-jwt) library:
```java
// verify org_id using java-jwt, if needing to check against a list of valid organizations
Tokens tokens = authenticationController.handle(req, res);
String idToken = tokens.getIdToken();
List<String> expectedOrgIds = Arrays.asList("ORG_ID_1", "ORG_ID_2");
DecodedJWT jwt = JWT.decode("TOKEN");
String jwtOrgId = jwt.getClaim("org_id").asString();
if (!expectedOrgIds.contains(jwtOrgId)) {
    // token invalid, do not trust
}
```

For more information, please read [Work with Tokens and Organizations](https://auth0.com/docs/organizations/using-tokens) on Auth0 Docs.

### Accept user invitations

Accept a user invitation by using `withInvitation()` when configuring the `AuthenticationController` (you must also specify the organization):

```java
AuthenticationController controller = AuthenticationController.newBuilder("{DOMAIN}", "{CLIENT_ID}", "{CLIENT_SECRET}")
        .withOrganization("ORG_ID")
        .withInvitation("INVITATION_ID")
        .build();
```

The ID of the invitation and organization are available as query parameters on the invitation URL, e.g., `https://your-domain.auth0.com/login?invitation={INVITATION_ID}&organization={ORG_ID}&organization_name={ORG_NAME}`

## Multiple Custom Domains Support

Multiple Custom Domains (MCD) lets you resolve the Auth0 domain per request while keeping a single SDK instance. This is useful when one application serves multiple custom domains (for example, `brand-1.my-app.com` and `brand-2.my-app.com`), each mapped to a different `Auth0` custom domain.

`MCD` is enabled by providing a `DomainResolver` function instead of a static domain string, enabling you to dynamically define the `Auth0` custom domain at run-time.

Resolver mode is intended for the custom domains of a single `Auth0` tenant. It is not a supported way to connect multiple `Auth0` tenants to one application.

### Dynamic Domain Resolver

Provide a resolver function to select the domain at runtime. The resolver should return the `Auth0 Custom Domain` (for example, `brand-1.custom-domain.com`). Returning `null` or an empty value throws `IllegalStateException`.

### Configure with a DomainResolver

Implement the `DomainResolver` interface to resolve the domain dynamically based on the incoming request. The domain can be derived from a subdomain, request header, query parameter, or any other request attribute:

```java
DomainResolver domainResolver = (HttpServletRequest request) -> {
    // Example: resolve from a custom header
    String tenant = request.getHeader("X-Tenant-Domain");
    return tenant != null ? tenant : "default-tenant.auth0.com";
};

AuthenticationController controller = AuthenticationController
        .newBuilder(domainResolver, "YOUR-CLIENT-ID", "YOUR-CLIENT-SECRET")
        .build();
```

### Resolve domain from subdomain

```java
DomainResolver domainResolver = (HttpServletRequest request) -> {
    // e.g., "acme.myapp.com" -> "acme.auth0.com"
    String host = request.getServerName();
    String subdomain = host.split("\\.")[0];
    return subdomain + ".auth0.com";
};

AuthenticationController controller = AuthenticationController
        .newBuilder(domainResolver, "YOUR-CLIENT-ID", "YOUR-CLIENT-SECRET")
        .build();
```

### Building the authorize URL and handling the callback

The login and callback servlets work the same way as with a static domain. The library automatically stores the resolved domain and issuer in transient cookies during the authorization flow, and retrieves them when handling the callback:

```java
// LoginServlet - domain is resolved automatically per request
@WebServlet(urlPatterns = {"/login"})
public class LoginServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        String authorizeUrl = controller
                .buildAuthorizeUrl(req, res, "https://myapp.com/callback")
                .build();
        res.sendRedirect(authorizeUrl);
    }
}

// CallbackServlet - domain/issuer retrieved from cookies and validated
@WebServlet(urlPatterns = {"/callback"})
public class CallbackServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException, ServletException {
        try {
            Tokens tokens = controller.handle(req, res);

            // Access the domain and issuer that were used for this authentication
            String domain = tokens.getDomain();   // e.g., "acme.auth0.com"
            String issuer = tokens.getIssuer();    // e.g., "https://acme.auth0.com/"

            // Use domain/issuer for tenant-specific session management
            req.getSession().setAttribute("auth0_domain", domain);

            res.sendRedirect("/dashboard");
        } catch (IdentityVerificationException e) {
            // handle authentication error
        }
    }
}
```

### How it works

1. When `buildAuthorizeUrl()` is called, the `DomainResolver` resolves the domain from the current request. The resolved domain is stored in a transient cookie named after the login's state (`com.auth0.origin_domain.{state}`), HMAC-signed with the client secret and bound to that state. Each login, for example in another browser tab, keeps its own domain.
2. When the callback is handled via `handle()`, the domain is read from the cookie for the callback's `state` and its signature is checked. If the cookie is missing or invalid, the `DomainResolver` is called again for the callback request. The issuer is always derived from that domain, never read from a cookie. The library creates a domain-specific API client for the code exchange and validates that the ID token's `iss` claim matches the expected issuer.
3. The returned `Tokens` object includes `getDomain()` and `getIssuer()` for use in tenant-specific logic.

### Redirect URI requirements

When using MCD, the `redirectUri` passed to `buildAuthorizeUrl()` must be an **absolute URL**. The SDK does not infer it from the request. In MCD deployments, you will typically resolve the redirect URI per request so each domain uses the correct callback URL:

```java
@Override
protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
    // Resolve redirect URI based on the incoming request's host
    String redirectUri = req.getScheme() + "://" + req.getServerName() + "/callback";

    String authorizeUrl = controller
            .buildAuthorizeUrl(req, res, redirectUri)
            .build();
    res.sendRedirect(authorizeUrl);
}
```

You must validate the host and scheme safely for your deployment to prevent open redirect attacks.

### Legacy sessions and migration

When moving from a static domain setup to a `DomainResolver`, existing sessions can continue to work if the resolver returns the same Auth0 custom domain that was used for those legacy sessions.

If the resolver returns a different domain, the SDK treats the session as missing and requires the user to sign in again. This is intentional to keep sessions isolated per domain.

### Security requirements

When configuring the `DomainResolver`, you are responsible for ensuring that all resolved domains are trusted. Mis-configuring the domain resolver is a critical security risk that can lead to authentication bypass on the relying party (RP) or expose the application to Server-Side Request Forgery (SSRF).

**Single tenant limitation:**
The `DomainResolver` is intended solely for multiple custom domains belonging to the same Auth0 tenant. It is not a supported mechanism for connecting multiple Auth0 tenants to a single application.

**Secure proxy requirement:**
When using MCD, your application must be deployed behind a secure edge or reverse proxy (e.g., Cloudflare, Nginx, or AWS ALB). The proxy must be configured to sanitize and overwrite `Host` and `X-Forwarded-Host` headers before they reach your application.

Without a trusted proxy layer to validate these headers, an attacker can manipulate the domain resolution process. This can result in malicious redirects, where users are sent to unauthorized or fraudulent endpoints during the login and logout flows.

## Refresh Token Grant (MRRT)

Exchange a refresh token for a fresh set of tokens using Auth0's [refresh token grant](https://auth0.com/docs/secure/tokens/refresh-tokens). This supports [Multi-Resource Refresh Token (MRRT)](https://auth0.com/docs/secure/tokens/refresh-tokens/multi-resource-refresh-token) flows, where a single refresh token can obtain access tokens for multiple APIs by varying the requested `audience` and `scope`.

The library remains stateless: your application owns storage of the refresh token, caching of the resulting access tokens, and any concurrency control around refresh-token rotation.

```java
Tokens tokens = controller.renewAuth("YOUR-REFRESH-TOKEN")
        .withAudience("https://my-api.example.com")
        .withScope("openid profile read:messages")
        .execute();

String accessToken = tokens.getAccessToken();
// When refresh-token rotation is enabled, a new refresh token is returned and supersedes the
// one used here — persist it.
String rotatedRefreshToken = tokens.getRefreshToken();
```

> **Note:** If the requested `audience` is not permitted by the application's MRRT policy, Auth0 does not error — it returns a token for the default audience instead. Always verify the `aud` claim of the returned access token.

The refresh-token grant does not return an ID token, so `tokens.getIdToken()` is typically `null`.

> **Session ceiling:** if the connection emits the IPSIE `session_expiry` claim, pass the persisted
> ceiling via `withSessionExpiresAt(...)` so the refresh is gated against it. See
> [IPSIE session_expiry](#ipsie-session_expiry-upstream-idp-session-ceiling).

### Using MRRT with Multiple Custom Domains

When using a `DomainResolver`, pass the domain explicitly so the grant targets the correct tenant. This is required because a refresh can occur outside of an HTTP request:

```java
Tokens tokens = controller.renewAuth("YOUR-REFRESH-TOKEN", "acme.auth0.com")
        .withAudience("https://my-api.example.com")
        .execute();
```

Alternatively, pass the `HttpServletRequest` to let the resolver derive the domain:

```java
Tokens tokens = controller.renewAuth("YOUR-REFRESH-TOKEN", request).execute();
```

## Custom Token Exchange (CTE)

[Custom Token Exchange](https://auth0.com/docs/authenticate/custom-token-exchange) (RFC 8693) exchanges an external `subject_token` for a set of Auth0 tokens. There are two variants:

- **`loginWithCustomTokenExchange(...)`** — applies login semantics and **always verifies** the returned ID token. Use this to establish an authenticated session.
- **`customTokenExchange(...)`** — a utility exchange that returns the tokens without verification, suitable for obtaining tokens for a downstream API.

```java
// Login semantics: the returned ID token is verified.
Tokens tokens = controller.loginWithCustomTokenExchange("EXTERNAL-SUBJECT-TOKEN", "urn:acme:legacy-token")
        .withAudience("https://my-api.example.com")
        .withScope("openid profile")
        .execute();

// Utility exchange: tokens are returned without ID token verification.
Tokens apiTokens = controller.customTokenExchange("EXTERNAL-SUBJECT-TOKEN", "urn:acme:legacy-token")
        .withAudience("https://my-api.example.com")
        .execute();
```

The `subjectTokenType` is a customer-defined URI describing the external token. Configure a matching [Custom Token Exchange profile](https://auth0.com/docs/authenticate/custom-token-exchange) in the Auth0 Dashboard.

### Organizations with Custom Token Exchange

When an organization is configured via `withOrganization(...)`, the library validates the `org_id`/`org_name` claim. Because that claim lives in the ID token, the ID token is fully verified on either variant whenever an organization is in play:

```java
Tokens tokens = controller.loginWithCustomTokenExchange("EXTERNAL-SUBJECT-TOKEN", "urn:acme:legacy-token")
        .withOrganization("org_123")
        .execute();
```

### Using CTE with Multiple Custom Domains

When using a `DomainResolver`, pass the domain explicitly. A token exchange can occur outside of an HTTP request, where the domain cannot otherwise be resolved:

```java
Tokens tokens = controller.loginWithCustomTokenExchange("EXTERNAL-SUBJECT-TOKEN", "urn:acme:legacy-token", "acme.auth0.com")
        .execute();
```

## Token Vault (Federated Connection Access Tokens)

[Token Vault](https://auth0.com/docs/secure/tokens/token-vault) exchanges an Auth0 token for an external identity provider's access token (for example Google, GitHub, or Slack), so your application can call that provider's API on the user's behalf. The returned access token is the external provider's token — opaque to your application — and the grant returns no ID token and no refresh token.

The library remains stateless: your application owns storage of the subject token, caching of the resulting connection access token, and any concurrency control.

The subject token can be an Auth0 refresh token or access token. Use the typed factory method that matches what you hold; a generic overload accepts a caller-supplied subject-token-type for other cases.

```java
// Exchange a refresh token for the connection's access token.
Tokens tokens = controller.getTokenForConnectionWithRefreshToken("google-oauth2", "YOUR-REFRESH-TOKEN")
        .execute();

// Or exchange an access token.
Tokens tokens = controller.getTokenForConnectionWithAccessToken("google-oauth2", "YOUR-ACCESS-TOKEN")
        .execute();

// The access token is the external provider's token; the ID and refresh tokens are null.
String connectionAccessToken = tokens.getAccessToken();
```

Optionally set a `login_hint` — the user's ID within the identity provider (for example, the Google user ID when the connection is `google-oauth2`):

```java
Tokens tokens = controller.getTokenForConnectionWithRefreshToken("google-oauth2", "YOUR-REFRESH-TOKEN")
        .withLoginHint("google-user-id")
        .execute();
```

For subject-token-types other than the refresh-token and access-token variants, use the generic overload and pass the subject-token-type URN explicitly:

```java
Tokens tokens = controller.getTokenForConnection("google-oauth2", "YOUR-SUBJECT-TOKEN", "urn:ietf:params:oauth:token-type:refresh_token")
        .execute();
```

### Using Token Vault with Multiple Custom Domains

A connection exchange is bound to the domain the subject token was issued for at login. When using a `DomainResolver`, pass that domain explicitly — supply the value stored from `Tokens.getDomain()` at login. This is required because a connection exchange can occur outside of an HTTP request:

```java
Tokens tokens = controller.getTokenForConnectionWithRefreshToken("google-oauth2", "YOUR-REFRESH-TOKEN", "acme.auth0.com")
        .execute();
```

Alternatively, pass the `HttpServletRequest` to let the resolver derive the domain. Note that if the resolver resolves the request to a different domain than the one the subject token was issued for, Auth0 will reject the grant:

```java
Tokens tokens = controller.getTokenForConnectionWithRefreshToken("google-oauth2", "YOUR-REFRESH-TOKEN", request)
        .execute();
```

## Client-Initiated Backchannel Authentication (CIBA)

[CIBA](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow) is a decoupled flow: the application initiates authentication and the user approves it out-of-band on a separate device (e.g., a push notification to their phone). It is a **two-step** flow:

1. **Initiate** (`backChannelAuthorize`) — ask Auth0 to authenticate the user; receive an `auth_req_id`, a polling `interval`, and an `expires_in`.
2. **Poll** (`backChannelPoll`) — poll the token endpoint until the user approves (yielding verified `Tokens`) or a terminal error occurs.

The library is deliberately stateless and **the application owns the polling loop** — this keeps it safe for horizontally-scaled deployments. Honor the `interval` returned by the initiate step, and stop on terminal errors.

### Step 1: Initiate

The `login_hint` identifies the user. Auth0 expects the `iss_sub` shape:

```java
Map<String, Object> loginHint = new HashMap<>();
loginHint.put("format", "iss_sub");
loginHint.put("iss", "https://YOUR-AUTH0-DOMAIN/");
loginHint.put("sub", "auth0|abc123");

BackChannelAuthorizeResponse authorize = controller
        .backChannelAuthorize("openid profile", "Approve login request 1234", loginHint)
        .withAudience("https://my-api.example.com")   // optional
        .withRequestedExpiry(300)                       // optional, seconds
        .execute();

String authReqId = authorize.getAuthReqId();
Integer interval = authorize.getInterval();   // seconds between polls
Long expiresIn = authorize.getExpiresIn();     // seconds until auth_req_id expires
```

### Step 2: Poll

Poll no more frequently than `interval`. Use the typed helpers on `BackChannelAuthorizationException` to drive the loop — `authorization_pending` and `slow_down` are non-terminal (keep polling), while `expired_token` and `access_denied` are terminal (stop):

```java
try {
    Tokens tokens = controller.backChannelPoll(authReqId).execute();
    // Success — the ID token has been verified.
    String idToken = tokens.getIdToken();
} catch (BackChannelAuthorizationException e) {
    if (e.isAuthorizationPending()) {
        // User has not approved yet — wait `interval` seconds and poll again.
    } else if (e.isSlowDown()) {
        // Polling too fast — increase the interval (commonly by 5 seconds) and poll again.
    } else if (e.isExpiredToken()) {
        // Terminal — the auth_req_id expired. Start over with backChannelAuthorize.
    } else if (e.isAccessDenied()) {
        // Terminal — the user rejected the request.
    }
} catch (IdentityVerificationException e) {
    // The returned ID token failed verification.
}
```

> **Note:** CIBA returns no refresh token, and the token type is reported as `Bearer`. `tokens.getRefreshToken()` is `null`.

### Using CIBA with Multiple Custom Domains

The `auth_req_id` is bound to the domain it was issued for, so the poll **must** target that same domain. When using a `DomainResolver`, pass the domain explicitly on both steps — polling commonly happens outside the initiating HTTP request, so store the domain alongside the `auth_req_id`:

```java
BackChannelAuthorizeResponse authorize = controller
        .backChannelAuthorize("openid profile", "Approve login", loginHint, "acme.auth0.com")
        .execute();

// ...later, on the poll timer:
Tokens tokens = controller.backChannelPoll(authReqId, "acme.auth0.com").execute();
```

The no-domain overloads (`backChannelAuthorize(...)` / `backChannelPoll(...)`) are only valid when the controller is configured with a fixed domain; calling them on a `DomainResolver`-backed controller throws `IllegalStateException`.

## Allow a clock skew for token validation

During the authentication flow, the ID token is verified and validated to ensure it is secure. Time-based claims such as the time the token was issued at and the token's expiration are verified to ensure the token is valid.
To accommodate potential small differences in system clocks, this library allows a default of **60 seconds** of clock skew.

You can customize the clock skew as shown below:

```java
AuthenticationController authController = AuthenticationController.newBuilder("YOUR-DOMAIN", "YOUR-CLIENT-ID", "YOUR-CLIENT-SECRET")
    .withClockSkew(60 * 2) // 2 minutes
    .build();
```

## PKCE

[PKCE](https://www.rfc-editor.org/rfc/rfc7636) (`S256`) is enabled by default for login, because the default `response_type` is `code`. It applies to every login whose `response_type` contains `code` (`code`, `code id_token`), for both `build()` and `fromPushedAuthorizationRequest()`, and it can't be turned off. It isn't used for implicit logins (`id_token`, `id_token token`), or for flows that don't go through `/authorize` (refresh token, Custom Token Exchange, Token Vault, CIBA). No configuration is needed:

- `buildAuthorizeUrl(...)` adds `code_challenge` and `code_challenge_method=S256` to the authorize request, and stores the matching verifier in the HMAC-signed `com.auth0.code_verifier.{state}` cookie.
- `handle(...)` reads that cookie for the callback's `state` and sends it as `code_verifier` on the code exchange, together with your client secret.

If the verifier cookie is missing, or its signature doesn't verify, `handle(...)` throws an `InvalidRequestException` with the code `a0.missing_code_verifier` and does not call the token endpoint:

```java
try {
    Tokens tokens = authController.handle(request, response);
} catch (IdentityVerificationException e) {
    if ("a0.missing_code_verifier".equals(e.getCode())) {
        // The PKCE cookie didn't reach the callback: start a new login
        response.sendRedirect("/login");
        return;
    }
    // handle other errors
}
```

| Cause | Result |
|-------|--------|
| The cookie expired (10 minutes) or was dropped before reaching the callback | `a0.missing_code_verifier` |
| The callback was opened in a different browser from the one that started the login | `a0.missing_code_verifier` |
| The login started before the upgrade and completed after it | `a0.missing_code_verifier` (once) |
| During a rolling deploy, the login started on an upgraded instance and completed on an old one | `a0.api_error` at the code exchange (once) |
| During a rolling deploy, the login started on an old instance and completed on an upgraded one | `a0.missing_code_verifier` (once) |

In every case the user only needs to log in again.

A callback that carries a valid `state` but no `code` throws an `InvalidRequestException` with the code `a0.missing_authorization_code`.

> **Note:** The callback must be processed with `handle(...)`. If your application exchanges the code itself, that exchange will be rejected, because it doesn't send the `code_verifier`. `code_challenge` and `code_challenge_method` are set by the SDK, so passing either one to `withParameter(...)` throws an `IllegalArgumentException`.

## Changing the OAuth response_type

By default, this library uses the `code` response_type. This can be changed by specifying the desired `response_type` on the `AuthenticationController#Builder`:

```java
AuthenticationController authController = AuthenticationController.newBuilder("YOUR-AUTH0-DOMAIN", "YOUR-CLIENT-ID", "YOUR-CLIENT-SECRET")
    .withResponseType("id_token code")
    .build();
```

## HTTP logging

Once you have created the instance of the `AuthenticationController`, you can enable HTTP logging for all Requests and Responses to debug a specific endpoint.
**This will log everything including sensitive information** - do not use it in a production environment.

```java
authController.setLoggingEnabled(true);
```

## IPSIE session_expiry (upstream IdP session ceiling)

When an enterprise connection has **"Use ID Token for Session Expiry"**
(`id_token_session_expiry_supported: true`) enabled, Auth0 adds a `session_expiry` claim to
the ID token: an absolute Unix timestamp (seconds) that caps how long the session may live,
independent of the `exp` token lifetime.

This library does not own a session. It reads and validates the claim at login, exposing it
via `Tokens.getSessionExpiresAt()` (seconds, or `null` when absent) and
`Tokens.isSessionExpired(...)`. Persisting the value and enforcing the ceiling is the
application's job.

> :warning: **The claim must be an integer number of seconds since the epoch.** The value is
> emitted by your tenant, so the most common mistake is emitting
> **milliseconds** (a `getTime()` without the `/ 1000`). A millisecond-scale value is **not**
> enforced as a date thousands of years out — it is out of range, so the library treats it as
> "no ceiling" and enforcement is silently **off**. Any non-numeric, zero, or negative value is
> likewise ignored (fails open to "no ceiling") rather than locking users out. 

Persist it at login alongside the tokens (`null` means "no ceiling", store as-is):

```java
Tokens tokens = authenticationController.handle(request, response);
request.getSession().setAttribute("sessionExpiresAt", tokens.getSessionExpiresAt());
```

**Login can now fail on this claim.** When the connection option is on and the emitted
`session_expiry` is at or before the token's issued-at time (already expired), `handle()` throws
an `IdentityVerificationException` for which `isSessionExpiryError()` returns `true` — a new error
out of `handle()` that apps enabling the option weren't previously catching. Send the user back to
log in:

```java
try {
    Tokens tokens = authenticationController.handle(request, response);
    request.getSession().setAttribute("sessionExpiresAt", tokens.getSessionExpiresAt());
} catch (IdentityVerificationException e) {
    if (e.isSessionExpiryError()) {
        response.sendRedirect("/login");
        return;
    }
    throw e;
}
```

On every session read, check the persisted ceiling directly with the static helper (no need to
reconstruct a `Tokens`). When it returns `true`, drop the session and fall through to your existing
redirect-to-login path:

```java
HttpSession session = request.getSession();
Long sessionExpiresAt = (Long) session.getAttribute("sessionExpiresAt");

if (Tokens.isSessionExpired(sessionExpiresAt, Tokens.DEFAULT_SESSION_EXPIRY_LEEWAY)) {
    session.invalidate();
    response.sendRedirect("/login");
}
```

The leeway is a 30s clock-skew allowance that treats the session as expired slightly *early*; pass
`0` for an exact comparison. (When you hold a live `Tokens` instance, the instance methods
`tokens.isSessionExpired()` / `tokens.isSessionExpired(0)` do the same thing against its own
ceiling.)

### Enforcing the ceiling on refresh

The ceiling must be honored on **refresh**, not just on session reads: renewing an access token past
the ceiling defeats the point of the upstream session limit. If you use this library's refresh-token
grant (see [Refresh Token Grant (MRRT)](#refresh-token-grant-mrrt)), hand the persisted ceiling to
`withSessionExpiresAt(...)` and the SDK enforces it for you — `execute()` throws
`SessionExpiredException` **before** calling the token endpoint when the ceiling has passed, and
carries the same ceiling forward onto the returned `Tokens` (the refresh grant returns no ID token,
so there is no fresh `session_expiry` to re-read):

```java
Long sessionExpiresAt = (Long) session.getAttribute("sessionExpiresAt");
try {
    Tokens tokens = authenticationController.renewAuth(refreshToken, domain)
            .withSessionExpiresAt(sessionExpiresAt)
            .execute();
    // ceiling is preserved on the result — persist it as-is for the next refresh
    session.setAttribute("sessionExpiresAt", tokens.getSessionExpiresAt());
} catch (SessionExpiredException e) {
    session.invalidate();
    response.sendRedirect("/login");
}
```

If instead you refresh tokens **outside** this SDK, run the same check yourself **before** calling
the token endpoint with `grant_type=refresh_token`:

```java
if (Tokens.isSessionExpired(sessionExpiresAt, Tokens.DEFAULT_SESSION_EXPIRY_LEEWAY)) {
    // do not refresh — re-authenticate instead
}
```

Either way, the ceiling is fixed at login and does **not** advance on refresh, so carry the original
value forward.
