# Change Log

## [2.0.0-beta.3](https://github.com/auth0/auth0-java-mvc-common/tree/2.0.0-beta.3) (2026-12-17)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/2.0.0-beta.2...2.0.0-beta.3)

**Added**
- **PKCE (S256) enabled by default** for every login whose `response_type` contains `code` (`code`, `code id_token`), including Pushed Authorization Requests. Always on, no configuration or opt-out. The code verifier is stored in a state-bound, HMAC-signed transient cookie (`com.auth0.code_verifier.{state}`); a missing or invalid verifier fails with `a0.missing_code_verifier` before the token endpoint is called. See the PKCE section in `EXAMPLES.md` and §10 of `MIGRATION_GUIDE.md`. [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))

**Changed**
- The origin domain cookie is now one cookie per login: `com.auth0.origin_domain.{state}` replaces the shared `com.auth0.origin_domain`. [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))
- `AuthorizeUrl.withParameter(...)` now rejects `code_challenge` and `code_challenge_method`. [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))
- Logins in progress during an upgrade fail once (`a0.missing_code_verifier`, or `a0.api_error` during a rolling deploy); users just need to log in again. Apps that call `buildAuthorizeUrl(...)` but exchange the code themselves instead of using `handle(...)` will be rejected. [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))

**Fixed**
- A callback with a valid `state` but no `code` now throws `InvalidRequestException` (`a0.missing_authorization_code`) instead of an `IllegalArgumentException` (HTTP 500). [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))
- Transient cookies, including the `_`-prefixed legacy fallback cookie, now use the configured cookie path (`withCookiePath`) when set and deleted. Previously they could survive deletion or not be sent to the callback. [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))
- All of a login's transient cookies are now read and deleted on every callback exit path, including error callbacks and state mismatches. [\#277](https://github.com/auth0/auth0-java-mvc-common/pull/277) ([tanya732](https://github.com/tanya732))

---

## [2.0.0-beta.2](https://github.com/auth0/auth0-java-mvc-common/tree/2.0.0-beta.2) (2026-07-31)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/2.0.0-beta.1...2.0.0-beta.2)

**Added**
- **Token Vault**: exchange an Auth0 token for an external identity provider's access token via the federated-connection grant, so applications can call a provider's API (Google, GitHub, Slack, …) on the user's behalf.[\#259](https://github.com/auth0/auth0-java-mvc-common/pull/259) ([kailash-b](https://github.com/kailash-b))

- **IPSIE `session_expiry`** (upstream IdP session ceiling): when an enterprise connection has "Use ID Token for Session Expiry" enabled, the `session_expiry` claim is read and validated at login and exposed via `Tokens.getSessionExpiresAt()` ([tanya732](https://github.com/tanya732))

**Changed**
- Upgraded `com.auth0:auth0` from 3.10.0 to 4.1.0 [\#258](https://github.com/auth0/auth0-java-mvc-common/pull/258) ([kailash-b](https://github.com/kailash-b))

---

## [2.0.0-beta.1](https://github.com/auth0/auth0-java-mvc-common/tree/2.0.0-beta.1) (2026-07-15)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/2.0.0-beta.0...2.0.0-beta.1)

**Added**
- Refresh Token Grant (MRRT): `AuthenticationController.renewAuth(...)` exchanges a refresh token for a new set of tokens, supporting Multi-Resource Refresh Token flows via `withAudience()`/`withScope()` [\#242](https://github.com/auth0/auth0-java-mvc-common/pull/242) ([tanya732](https://github.com/tanya732))
- Custom Token Exchange (CTE): `AuthenticationController.customTokenExchange(...)` and `loginWithCustomTokenExchange(...)` exchange an external `subject_token` for Auth0 tokens (RFC 8693) [\#253](https://github.com/auth0/auth0-java-mvc-common/pull/253) ([tanya732](https://github.com/tanya732))
- Client-Initiated Backchannel Authentication (CIBA): `AuthenticationController.backChannelAuthorize(...)` and `backChannelPoll(...)` support the decoupled, app-owned polling flow, with `BackChannelAuthorizationException` typed helpers (`isAuthorizationPending()`, `isSlowDown()`, `isExpiredToken()`, `isAccessDenied()`) [\#254](https://github.com/auth0/auth0-java-mvc-common/pull/254) ([tanya732](https://github.com/tanya732))

> All three flows are stateless and support Multiple Custom Domains (MCD) via domain-qualified overloads. Merged via [\#255](https://github.com/auth0/auth0-java-mvc-common/pull/255).

---

## [2.0.0-beta.0](https://github.com/auth0/auth0-java-mvc-common/tree/2.0.0-beta.0) (2026-05-29)

This is the first beta release of the v2 major version. See the [Migration Guide](MIGRATION_GUIDE.md) for full upgrade instructions.

**Added**
- Jakarta EE 10 / Jakarta Servlet 6.0 support (replaces `javax.servlet`) [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Transaction-keyed cookies to prevent multi-tab OAuth state race conditions [\#231](https://github.com/auth0/auth0-java-mvc-common/pull/231) ([tanya732](https://github.com/tanya732))
- `withHttpClient(Auth0HttpClient)` builder method for custom HTTP client configuration [\#234](https://github.com/auth0/auth0-java-mvc-common/pull/234) ([tanya732](https://github.com/tanya732))
- Algorithm auto-detection from token `alg` header (RS256/HS256) [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- ID Token signature is now always verified — no code path allows unverified tokens [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- MCD security fix: HMAC-signed origin domain cookies bound to state parameter [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- JPMS module support (`com.auth0.mvc.commons`) [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- ID Token validation delegated to auth0-java v3's `IdTokenVerifier` [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Migration guide for v1 to v2 upgrade [\#233](https://github.com/auth0/auth0-java-mvc-common/pull/233) ([tanya732](https://github.com/tanya732))

**Changed**
- Minimum Java version raised from 8 to 17 [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Upgraded auth0-java from v2 to v3.5.1 (`AuthAPI.newBuilder()` pattern) [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Upgraded java-jwt from v3 to v4.5.0 [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Upgraded jwks-rsa to v0.24.1 [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))

**Removed**
- Deprecated `handle(HttpServletRequest)` — use `handle(HttpServletRequest, HttpServletResponse)` instead [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Deprecated `buildAuthorizeUrl(HttpServletRequest, String)` — use `buildAuthorizeUrl(HttpServletRequest, HttpServletResponse, String)` instead [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- `withHttpOptions(HttpOptions)` on Builder — use `withHttpClient(Auth0HttpClient)` instead [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- `InvalidRequestException.getDescription()` — use `getMessage()` instead [\#154](https://github.cm/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Custom signature verifier classes: `IdTokenVerifier`, `SignatureVerifier`, `AsymmetricSignatureVerifier`, `SymmetricSignatureVerifier`, `AlgorithmNameVerifier`, `TokenValidationException` [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))
- Session-based storage classes: `RandomStorage`, `SessionUtils` [\#154](https://github.com/auth0/auth0-java-mvc-common/pull/154) ([tanya732](https://github.com/tanya732))

> **Note:** All deprecated endpoints from v1.x have been removed in this release. Session (HTTP Session) based state/nonce storage has been replaced with secure transient cookies — the library no longer uses `HttpSession` for OAuth state management.

---

## [1.12.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.12.0) (2026-04-09)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.11.1...1.12.0)

**Added**
- Feat: Added MCD Support [\#199](https://github.com/auth0/auth0-java-mvc-common/pull/199) ([tanya732](https://github.com/tanya732))

## [1.11.1](https://github.com/auth0/auth0-java-mvc-common/tree/1.11.1) (2025-09-12)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.11.0...1.11.1)

**Added**
- Updated apache commons package version [\#165](https://github.com/auth0/auth0-java-mvc-common/pull/165) ([tanya732](https://github.com/tanya732))

## [1.11.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.11.0) (2023-12-19)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.10.0...1.11.0)

**Changed**
- [SDK-4670] Improved state handling errors [\#140](https://github.com/auth0/auth0-java-mvc-common/pull/140) ([jimmyjames](https://github.com/jimmyjames))

**Security**
- Update dependencies for CVE-2023-3635 [\#137](https://github.com/auth0/auth0-java-mvc-common/pull/137) ([jimmyjames](https://github.com/jimmyjames))

## [1.10.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.10.0) (2023-07-18)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.9.5...1.10.0)

** Added**
- Support using organization name [\#132](https://github.com/auth0/auth0-java-mvc-common/pull/132) ([jimmyjames](https://github.com/jimmyjames))

## [1.9.5](https://github.com/auth0/auth0-java-mvc-common/tree/1.9.5) (2023-03-11)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.9.4...1.9.5)

**Added**
- Support Pushed Authorization Requests [\#128](https://github.com/auth0/auth0-java-mvc-common/pull/128) ([jimmyjames](https://github.com/jimmyjames))
- Support configurable cookie path [\#129](https://github.com/auth0/auth0-java-mvc-common/pull/129) ([jimmyjames](https://github.com/jimmyjames))

## [1.9.4](https://github.com/auth0/auth0-java-mvc-common/tree/1.9.4) (2023-01-11)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.9.3...1.9.4)

This patch release does not contain any functional changes, but is being released using an updated signing key for verification as part of our commitment to best security practices. 
Please review [the README note for additional details.](https://github.com/auth0/auth0-java-mvc-common/blob/master/README.md)

**Security**
- Update dependencies [\#124](https://github.com/auth0/auth0-java-mvc-common/pull/124) ([jimmyjames](https://github.com/jimmyjames))

## [1.9.3](https://github.com/auth0/auth0-java-mvc-common/tree/1.9.3) (2022-10-26)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.9.2...1.9.3)

**Changed**
- Update to Gradle 6.9.2 and bump OSS plugin version [\#113](https://github.com/auth0/auth0-java-mvc-common/pull/113) ([jimmyjames](https://github.com/jimmyjames))

**Security**
- Update dependencies [\#119](https://github.com/auth0/auth0-java-mvc-common/pull/119) ([jimmyjames](https://github.com/jimmyjames))

## [1.9.2](https://github.com/auth0/auth0-java-mvc-common/tree/1.9.2) (2022-04-11)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.9.1...1.9.2)

**Security**
- Update auth0-java dependency [\#107](https://github.com/auth0/auth0-java-mvc-common/pull/107) ([jimmyjames](https://github.com/jimmyjames))
- Update OkHttp version [\#106](https://github.com/auth0/auth0-java-mvc-common/pull/106) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.9.1](https://github.com/auth0/auth0-java-mvc-common/tree/1.9.1) (2022-03-30)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.9.0...1.9.1)

**Security**
- Bump transitive jackson dependencies in auth0 libraries [\#104](https://github.com/auth0/auth0-java-mvc-common/pull/104) ([poovamraj](https://github.com/poovamraj))

## [1.9.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.9.0) (2022-03-14)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.8.2...1.9.0)

**Changed**
- Update auth0 dependencies and address CVE-2020-36518 [\#102](https://github.com/auth0/auth0-java-mvc-common/pull/102) ([jimmyjames](https://github.com/jimmyjames))

**Security**
- Update auth0 dependencies and address CVE-2020-36518 [\#102](https://github.com/auth0/auth0-java-mvc-common/pull/102) ([jimmyjames](https://github.com/jimmyjames))

## [1.8.2](https://github.com/auth0/auth0-java-mvc-common/tree/1.8.2) (2022-01-19)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.8.1...1.8.2)

**Security**
- Update auth0-java dependency [\#100](https://github.com/auth0/auth0-java-mvc-common/pull/100) ([poovamraj](https://github.com/poovamraj))

## [1.8.1](https://github.com/auth0/auth0-java-mvc-common/tree/1.8.1) (2022-01-17)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.8.0...1.8.1)

**Security**
- Update java jwt and jwks lib [\#98](https://github.com/auth0/auth0-java-mvc-common/pull/98) ([poovamraj](https://github.com/poovamraj))

## [1.8.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.8.0) (2021-07-06)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.7.0...1.8.0)

**Changed**
- Update Auth0 libraries to latest [\#89](https://github.com/auth0/auth0-java-mvc-common/pull/89) ([lbalmaceda](https://github.com/lbalmaceda))
- Update OSS release plugin version [\#88](https://github.com/auth0/auth0-java-mvc-common/pull/88) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.7.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.7.0) (2021-05-27)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.6.0...1.7.0)

**Added**
- [SDK-2565] Enable network client configuration [\#86](https://github.com/auth0/auth0-java-mvc-common/pull/86) ([jimmyjames](https://github.com/jimmyjames))

## [1.6.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.6.0) (2021-03-26)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.5.0...1.6.0)

**Added**
- Add support for Organizations feature [\#81](https://github.com/auth0/auth0-java-mvc-common/pull/81) ([jimmyjames](https://github.com/jimmyjames))

**Changed**
- Request processor refactor to builder [\#80](https://github.com/auth0/auth0-java-mvc-common/pull/80) ([jimmyjames](https://github.com/jimmyjames))

## [1.5.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.5.0) (2021-02-09)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.4.0...1.5.0)

**Changed**
- Update dependency versions [\#74](https://github.com/auth0/auth0-java-mvc-common/pull/74) ([jimmyjames](https://github.com/jimmyjames))

## [1.4.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.4.0) (2020-11-16)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.3.0...1.4.0)

**Added**
- Target Java 8 [\#68](https://github.com/auth0/auth0-java-mvc-common/pull/68) ([jimmyjames](https://github.com/jimmyjames))

## [1.3.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.3.0) (2020-07-02)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.2.0...1.3.0)

**Added**
- Allow cookies to always have the Secure attribute if configured [\#59](https://github.com/auth0/auth0-java-mvc-common/pull/59) ([jimmyjames](https://github.com/jimmyjames))

**Changed**
- Update dependencies [\#60](https://github.com/auth0/auth0-java-mvc-common/pull/60) ([jimmyjames](https://github.com/jimmyjames))

## [1.2.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.2.0) (2020-01-10)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.1.0...1.2.0)

**Added**
- Add SameSite Support [\#49](https://github.com/auth0/auth0-java-mvc-common/pull/49) ([jimmyjames](https://github.com/jimmyjames))

**Deprecated**
- Deprecate request-only methods [\#50](https://github.com/auth0/auth0-java-mvc-common/pull/50) ([jimmyjames](https://github.com/jimmyjames))

**Removed**
- Remove check that IAT claim must be in the future [\#52](https://github.com/auth0/auth0-java-mvc-common/pull/52) ([jimmyjames](https://github.com/jimmyjames))

## [1.1.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.1.0) (2019-10-29)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.11...1.1.0)

**Security**
- Improved OIDC compliance [\#43](https://github.com/auth0/auth0-java-mvc-common/pull/43) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.11](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.11) (2019-09-26)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.10...1.0.11)

**Security**
- Update dependencies to address CVE [\#41](https://github.com/auth0/auth0-java-mvc-common/pull/41) ([jimmyjames](https://github.com/jimmyjames))

## [1.0.10](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.10) (2019-08-15)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.9...1.0.10)

**Security**
- Update to latest Auth0 dependencies [\#39](https://github.com/auth0/auth0-java-mvc-common/pull/39) ([jimmyjames](https://github.com/jimmyjames))

## [1.0.9](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.9) (2019-07-03)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.8...1.0.9)

**Security**
- Update to latest auth0-java [\#35](https://github.com/auth0/auth0-java-mvc-common/pull/35) ([jimmyjames](https://github.com/jimmyjames))

## [1.0.8](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.8) (2019-06-04)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.7...1.0.8)

**Fixed**
- Rollback to fixed dependencies versions [\#33](https://github.com/auth0/auth0-java-mvc-common/pull/33) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.7](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.7) (2019-05-23)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.6...1.0.7)

**Security**
- Update dependencies [\#31](https://github.com/auth0/auth0-java-mvc-common/pull/31) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.6](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.6) (2019-05-02)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.5...1.0.6)

**Fixed**
- Allow telemetry to dynamically obtain the package version [\#28](https://github.com/auth0/auth0-java-mvc-common/pull/28) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.5](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.5) (2019-04-17)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.4...1.0.5)

**Changed**
- Bump dependencies [\#26](https://github.com/auth0/auth0-java-mvc-common/pull/26) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.4](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.4) (2019-03-11)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.3...1.0.4)

**Fixed**
- Revert auth0 dependencies scope to api (compile) [\#24](https://github.com/auth0/auth0-java-mvc-common/pull/24) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.3](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.3) (2019-01-03)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.2...1.0.3)

**Security**
- Bump Auth0 dependencies to fix security issue [\#20](https://github.com/auth0/auth0-java-mvc-common/pull/20) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.2](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.2) (2018-10-24)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.1...1.0.2)

**Security**
- Update dependencies  [\#16](https://github.com/auth0/auth0-java-mvc-common/pull/16) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.1](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.1) (2018-06-13)
[Full Changelog](https://github.com/auth0/auth0-java-mvc-common/compare/1.0.0...1.0.1)

**Security**
- Use latest auth0-java, java-jwt and jwks-rsa libraries [\#11](https://github.com/auth0/auth0-java-mvc-common/pull/11) ([lbalmaceda](https://github.com/lbalmaceda))

## [1.0.0](https://github.com/auth0/auth0-java-mvc-common/tree/1.0.0) (2017-05-24)

Reworked the library to support both **Code Grant** and **Implicit Grant** authentication flows by using the latest [Auth0-Java](https://github.com/auth0/auth0-java/) SDK. 

The changes from v0 includes:

- Simpler setup and configuration
- Use of Auth0 Hosted Login page and OAuth 2.0 endpoints for Authentication
- Support **Code Grant** and **Implicit Grant** flows.
- Support Public Key Rotation when verifying Token signatures (Implicit Grant)
