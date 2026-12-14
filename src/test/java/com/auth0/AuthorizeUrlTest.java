package com.auth0;

import com.auth0.client.auth.AuthAPI;
import com.auth0.exception.Auth0Exception;
import com.auth0.json.auth.PushedAuthorizationResponse;
import com.auth0.net.Request;
import com.auth0.net.Response;
import okhttp3.HttpUrl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletResponse;

import jakarta.servlet.http.HttpServletResponse;
import java.util.Collection;
import java.util.Map;

import static org.hamcrest.CoreMatchers.*;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.matchesPattern;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class AuthorizeUrlTest {

    private AuthAPI client;
    private HttpServletResponse response;

    @BeforeEach
    public void setUp() {
        client = AuthAPI.newBuilder("domain.auth0.com", "clientId", "clientSecret").build();
        response = new MockHttpServletResponse();
    }

    @Test
    public void shouldBuildValidStringUrl() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .build();
        assertThat(url, is(notNullValue()));
        assertThat(HttpUrl.parse(url), is(notNullValue()));
    }

    @Test
    public void shouldSetDefaultScope() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("scope"), is("openid"));
    }

    @Test
    public void shouldSetResponseType() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("response_type"), is("id_token token"));
    }

    @Test
    public void shouldSetRedirectUrl() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("redirect_uri"), is("https://redirect.to/me"));
    }

    @Test
    public void shouldSetConnection() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withConnection("facebook")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("connection"), is("facebook"));
    }

    @Test
    public void shouldSetAudience() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withAudience("https://api.auth0.com/")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("audience"), is("https://api.auth0.com/"));
    }

    @Test
    public void shouldSetNonceSameSiteAndLegacyCookieByDefault() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withState("stateVal")
                .withNonce("asdfghjkl")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("nonce"), is("asdfghjkl"));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        // state (2: main + legacy) + nonce (2: main + legacy) = 4
        assertThat(headers, hasItem(containsString("com.auth0.nonce.stateVal=asdfghjkl")));
        assertThat(headers, hasItem(containsString("_com.auth0.nonce.stateVal=asdfghjkl")));
    }

    @Test
    public void shouldSetNonceSameSiteAndNotLegacyCookieWhenConfigured() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withState("stateVal")
                .withNonce("asdfghjkl")
                .withLegacySameSiteCookie(false)
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("nonce"), is("asdfghjkl"));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers, hasItem(containsString("com.auth0.nonce.stateVal=asdfghjkl")));
        assertThat(headers, not(hasItem(containsString("_com.auth0.nonce"))));
    }

    @Test
    public void shouldSetStateSameSiteAndLegacyCookieByDefault() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withState("asdfghjkl")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("state"), is("asdfghjkl"));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers, hasItem(containsString("com.auth0.state.asdfghjkl=asdfghjkl")));
        assertThat(headers, hasItem(containsString("_com.auth0.state.asdfghjkl=asdfghjkl")));
    }

    @Test
    public void shouldSetStateSameSiteAndNotLegacyCookieWhenConfigured() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withState("asdfghjkl")
                .withLegacySameSiteCookie(false)
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("state"), is("asdfghjkl"));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));
        assertThat(headers, hasItem(containsString("com.auth0.state.asdfghjkl=asdfghjkl")));
    }

    @Test
    public void shouldSetSecureCookieWhenConfiguredTrue() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                .withState("asdfghjkl")
                .withSecureCookie(true)
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("state"), is("asdfghjkl"));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));
        assertThat(headers, hasItem(allOf(containsString("com.auth0.state.asdfghjkl=asdfghjkl"), containsString("Secure"), containsString("SameSite=Lax"))));
    }

    @Test
    public void shouldSetSecureCookieWhenConfiguredFalseAndSameSiteNone() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token")
                .withState("asdfghjkl")
                .withSecureCookie(false)
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("state"), is("asdfghjkl"));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers, hasItem(allOf(containsString("com.auth0.state.asdfghjkl=asdfghjkl"), containsString("Secure"), containsString("SameSite=None"))));
        assertThat(headers, hasItem(containsString("_com.auth0.state.asdfghjkl=asdfghjkl")));
    }

    @Test
    public void shouldSetNoCookiesWhenNonceAndStateNotSet() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("state"), nullValue());
        assertThat(HttpUrl.parse(url).queryParameter("nonce"), nullValue());

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(0));
    }

    @Test
    public void shouldSetScope() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withScope("openid profile email")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("scope"), is("openid profile email"));
    }

    @Test
    public void shouldSetCustomParameterScope() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                .withParameter("custom", "value")
                .build();
        assertThat(HttpUrl.parse(url).queryParameter("custom"), is("value"));
    }

    @Test
    public void shouldThrowWhenReusingTheInstance() {
        AuthorizeUrl builder = new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token");
        String firstCall = builder.build();
        assertThat(firstCall, is(notNullValue()));
        IllegalStateException e = assertThrows(IllegalStateException.class, builder::build);
        assertEquals("The AuthorizeUrl instance must not be reused.", e.getMessage());
    }

    @Test
    public void shouldThrowWhenChangingTheRedirectURI() {
        IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class,
                () -> new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                        .withParameter("redirect_uri", "new_value"));
        assertEquals("Redirect URI cannot be changed once set.", e.getMessage());
    }

    @Test
    public void shouldThrowWhenChangingTheResponseType() {
        IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class,
                () -> new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                        .withParameter("response_type", "new_value"));
        assertEquals("Response type cannot be changed once set.", e.getMessage());
    }

    @Test
    public void shouldThrowWhenChangingTheStateUsingCustomParameterSetter() {
        IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class,
                () -> new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                        .withParameter("state", "new_value"));
        assertEquals("Please, use the dedicated methods for setting the 'nonce' and 'state' parameters.", e.getMessage());
    }

    @Test
    public void shouldThrowWhenChangingTheNonceUsingCustomParameterSetter() {
        IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class,
                () -> new AuthorizeUrl(client, response, "https://redirect.to/me", "id_token token")
                        .withParameter("nonce", "new_value"));
        assertEquals("Please, use the dedicated methods for setting the 'nonce' and 'state' parameters.", e.getMessage());
    }

    @Test
    public void shouldGetAuthorizeUrlFromPAR() throws Exception {
        AuthAPI authAPIMock = mock(AuthAPI.class);
        Request requestMock = mock(Request.class);

        Response<PushedAuthorizationResponse> pushedAuthorizationResponseResponse = mock(Response.class);
        when(requestMock.execute()).thenReturn(pushedAuthorizationResponseResponse);
        when(requestMock.execute().getBody()).thenReturn(new PushedAuthorizationResponse("urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2", 90));

        when(authAPIMock.pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), anyMap()))
                .thenReturn(requestMock);
        when(authAPIMock.authorizeUrlWithPAR("urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2"))
                .thenReturn("https://domain.com/authorize?client_id=clientId&request_uri=urn%3Aexample%3Abwc4JK-ESC0w8acc191e-Y1LTC2");

        String url = new AuthorizeUrl(authAPIMock, response, "https://domain.com/callback", "code")
                .fromPushedAuthorizationRequest();

        assertThat(url, is("https://domain.com/authorize?client_id=clientId&request_uri=urn%3Aexample%3Abwc4JK-ESC0w8acc191e-Y1LTC2"));
    }

    @Test
    public void fromPushedAuthorizationRequestThrowsWhenRequestUriIsNull() throws Exception {
        AuthAPI authAPIMock = mock(AuthAPI.class);
        Request requestMock = mock(Request.class);
        Response<PushedAuthorizationResponse> pushedAuthorizationResponseResponse = mock(Response.class);
        when(requestMock.execute()).thenReturn(pushedAuthorizationResponseResponse);
        when(requestMock.execute().getBody()).thenReturn(new PushedAuthorizationResponse(null, 90));

        when(authAPIMock.pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), anyMap()))
                .thenReturn(requestMock);

        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () -> {
            new AuthorizeUrl(authAPIMock, response, "https://domain.com/callback", "code")
                    .fromPushedAuthorizationRequest();
        });

        assertThat(exception.getMessage(), is("The PAR request returned a missing or empty request_uri value"));
    }

    @Test
    public void fromPushedAuthorizationRequestThrowsWhenRequestUriIsEmpty() throws Exception {
        AuthAPI authAPIMock = mock(AuthAPI.class);
        Request requestMock = mock(Request.class);
        Response<PushedAuthorizationResponse> pushedAuthorizationResponseResponse = mock(Response.class);
        when(requestMock.execute()).thenReturn(pushedAuthorizationResponseResponse);
        when(requestMock.execute().getBody()).thenReturn(new PushedAuthorizationResponse("urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2", null));

        when(authAPIMock.pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), anyMap()))
                .thenReturn(requestMock);

        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () -> {
            new AuthorizeUrl(authAPIMock, response, "https://domain.com/callback", "code")
                    .fromPushedAuthorizationRequest();
        });

        assertThat(exception.getMessage(), is("The PAR request returned a missing expires_in value"));
    }

    @Test
    public void fromPushedAuthorizationRequestThrowsWhenExpiresInIsNull() throws Exception {
        AuthAPI authAPIMock = mock(AuthAPI.class);
        Request requestMock = mock(Request.class);
        Response<PushedAuthorizationResponse> pushedAuthorizationResponseResponse = mock(Response.class);
        when(requestMock.execute()).thenReturn(pushedAuthorizationResponseResponse);
        when(requestMock.execute().getBody()).thenReturn(new PushedAuthorizationResponse(null, 90));

        when(authAPIMock.pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), anyMap()))
                .thenReturn(requestMock);

        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () -> {
            new AuthorizeUrl(authAPIMock, response, "https://domain.com/callback", "code")
                    .fromPushedAuthorizationRequest();
        });

        assertThat(exception.getMessage(), is("The PAR request returned a missing or empty request_uri value"));
    }

    @Test
    public void fromPushedAuthorizationRequestThrowsWhenRequestThrows() throws Exception {
        AuthAPI authAPIMock = mock(AuthAPI.class);
        Request requestMock = mock(Request.class);

        when(requestMock.execute())
                .thenThrow(new Auth0Exception("error"));
        when(authAPIMock.pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), anyMap()))
                .thenReturn(requestMock);

        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () -> {
            new AuthorizeUrl(authAPIMock, response, "https://domain.com/callback", "code")
                    .fromPushedAuthorizationRequest();
        });

        assertThat(exception.getMessage(), is("error"));
        assertThat(exception.getCause(), instanceOf(Auth0Exception.class));
    }

    private static final String RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String PKCE_SECRET = "clientSecret";

    @Test
    public void shouldAddCodeChallengeAndStoreVerifierCookie() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                .withState("stateVal")
                .withOriginDomain("domain.com", PKCE_SECRET)
                .withCodeVerifier(RFC_VERIFIER)
                .build();

        HttpUrl parsed = HttpUrl.parse(url);
        assertThat(parsed.queryParameter("code_challenge"), is(RFC_CHALLENGE));
        assertThat(parsed.queryParameter("code_challenge_method"), is("S256"));
        assertThat(parsed.queryParameter("code_verifier"), is(nullValue()));

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers, hasItem(containsString("com.auth0.code_verifier.stateVal=" + signedVerifierCookieValue() + ";")));
    }

    @Test
    public void shouldStoreOriginDomainCookieKeyedByState() {
        new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                .withState("stateVal")
                .withOriginDomain("domain.com", PKCE_SECRET)
                .build();

        Collection<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers, hasItem(org.hamcrest.CoreMatchers.startsWith("com.auth0.origin_domain.stateVal=")));
        assertThat(headers, not(hasItem(org.hamcrest.CoreMatchers.startsWith("com.auth0.origin_domain="))));
    }

    @Test
    public void shouldRequireClientSecretToSignCodeVerifier() {
        AuthorizeUrl url = new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                .withState("stateVal")
                .withCodeVerifier(RFC_VERIFIER);

        IllegalStateException e = assertThrows(IllegalStateException.class, url::build);
        assertThat(e.getMessage(), is("A client secret is required to sign the PKCE code verifier cookie."));
        assertThat(response.getHeaders("Set-Cookie").size(), is(0));
    }

    @Test
    public void shouldNotAddCodeChallengeWhenVerifierNotSet() {
        String url = new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                .withState("stateVal")
                .build();

        assertThat(HttpUrl.parse(url).queryParameter("code_challenge"), is(nullValue()));
        assertThat(HttpUrl.parse(url).queryParameter("code_challenge_method"), is(nullValue()));
        for (String header : response.getHeaders("Set-Cookie")) {
            assertThat(header, not(containsString("com.auth0.code_verifier")));
        }
    }

    @Test
    public void shouldThrowWhenSettingCodeChallengeUsingCustomParameterSetter() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                        .withParameter("code_challenge", "abc"));
        assertThat(e.getMessage(), is("PKCE parameters are generated by the SDK and cannot be set manually."));
    }

    @Test
    public void shouldThrowWhenSettingCodeChallengeMethodUsingCustomParameterSetter() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new AuthorizeUrl(client, response, "https://redirect.to/me", "code")
                        .withParameter("code_challenge_method", "plain"));
        assertThat(e.getMessage(), is("PKCE parameters are generated by the SDK and cannot be set manually."));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void shouldSendCodeChallengeInPushedAuthorizationRequest() throws Exception {
        AuthAPI authAPIMock = mock(AuthAPI.class);
        Request requestMock = mock(Request.class);

        Response<PushedAuthorizationResponse> pushedAuthorizationResponseResponse = mock(Response.class);
        when(requestMock.execute()).thenReturn(pushedAuthorizationResponseResponse);
        when(requestMock.execute().getBody()).thenReturn(new PushedAuthorizationResponse("urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2", 90));

        when(authAPIMock.pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), anyMap()))
                .thenReturn(requestMock);
        when(authAPIMock.authorizeUrlWithPAR("urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2"))
                .thenReturn("https://domain.com/authorize?client_id=clientId&request_uri=urn%3Aexample%3Abwc4JK-ESC0w8acc191e-Y1LTC2");

        new AuthorizeUrl(authAPIMock, response, "https://domain.com/callback", "code")
                .withState("stateVal")
                .withOriginDomain("domain.com", PKCE_SECRET)
                .withCodeVerifier(RFC_VERIFIER)
                .fromPushedAuthorizationRequest();

        ArgumentCaptor<Map<String, String>> captor = ArgumentCaptor.forClass(Map.class);
        verify(authAPIMock).pushedAuthorizationRequest(eq("https://domain.com/callback"), eq("code"), captor.capture());
        assertThat(captor.getValue().get("code_challenge"), is(RFC_CHALLENGE));
        assertThat(captor.getValue().get("code_challenge_method"), is("S256"));
        assertThat(captor.getValue().containsKey("code_verifier"), is(false));
        assertThat(response.getHeaders("Set-Cookie"), hasItem(containsString("com.auth0.code_verifier.stateVal=" + signedVerifierCookieValue() + ";")));
    }

    private static String signedVerifierCookieValue() {
        try {
            return java.net.URLEncoder.encode(SignedCookieUtils.sign(RFC_VERIFIER, "stateVal", PKCE_SECRET), "UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new AssertionError(e);
        }
    }
}
