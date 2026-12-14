package com.auth0;

import org.hamcrest.beans.HasPropertyWithValue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import jakarta.servlet.http.Cookie;
import java.net.URLEncoder;
import java.util.Arrays;
import java.util.List;

import static org.hamcrest.CoreMatchers.*;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.matchesPattern;

public class TransientCookieStoreTest {

    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    public void setup() {
        request = new MockHttpServletRequest();
        response = new MockHttpServletResponse();
    }

    @Test
    public void shouldNotSetCookieIfStateIsNull() {
        TransientCookieStore.storeState(response, null, SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(0));
    }

    @Test
    public void shouldNotSetCookieIfNonceIsNull() {
        TransientCookieStore.storeNonce(response, null, "someState", SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(0));
    }

    @Test
    public void shouldNotSetNonceCookieIfStateIsNull() {
        TransientCookieStore.storeNonce(response, "nonceValue", null, SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(0));
    }

    @Test
    public void shouldSetStateCookieWithTransactionKey() {
        TransientCookieStore.storeState(response, "myState123", SameSite.LAX, false, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));
        // Cookie name should be "com.auth0.state.myState123"
        assertThat(headers.get(0), containsString("com.auth0.state.myState123=myState123"));
    }

    @Test
    public void shouldSetNonceCookieWithTransactionKey() {
        TransientCookieStore.storeNonce(response, "nonceVal", "myState123", SameSite.LAX, false, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));
        // Cookie name should be "com.auth0.nonce.myState123"
        assertThat(headers.get(0), containsString("com.auth0.nonce.myState123=nonceVal"));
    }

    @Test
    public void shouldSetStateSameSiteCookieAndFallbackCookie() {
        TransientCookieStore.storeState(response, "123456", SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));

        assertThat(headers.get(0), containsString("com.auth0.state.123456=123456"));
        assertThat(headers.get(0), containsString("SameSite=None"));
        assertThat(headers.get(0), containsString("Secure"));
        assertThat(headers.get(1), containsString("_com.auth0.state.123456=123456"));
    }

    @Test
    public void shouldSetStateSameSiteCookieAndNoFallbackCookie() {
        TransientCookieStore.storeState(response, "123456", SameSite.NONE, false, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));

        assertThat(headers.get(0), containsString("com.auth0.state.123456=123456"));
        assertThat(headers.get(0), containsString("SameSite=None"));
    }

    @Test
    public void shouldSetSecureCookieWhenSameSiteLaxAndConfigured() {
        TransientCookieStore.storeState(response, "123456", SameSite.LAX, true, true, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));

        assertThat(headers.get(0), containsString("Secure"));
        assertThat(headers.get(0), containsString("SameSite=Lax"));
    }

    @Test
    public void shouldSetSecureFallbackCookieWhenSameSiteNoneAndConfigured() {
        TransientCookieStore.storeState(response, "123456", SameSite.NONE, true, true, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));

        assertThat(headers.get(0), containsString("SameSite=None"));
        assertThat(headers.get(0), containsString("Secure"));
        assertThat(headers.get(1), containsString("Secure"));
    }

    @Test
    public void shouldNotSetSecureCookieWhenSameSiteLaxAndNotConfigured() {
        TransientCookieStore.storeState(response, "123456", SameSite.LAX, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));

        assertThat(headers.get(0), not(containsString("Secure")));
        assertThat(headers.get(0), containsString("SameSite=Lax"));
    }

    @Test
    public void shouldSetNonceSameSiteCookieAndFallbackCookie() {
        TransientCookieStore.storeNonce(response, "nonceVal", "stateVal", SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));

        assertThat(headers.get(0), containsString("com.auth0.nonce.stateVal=nonceVal"));
        assertThat(headers.get(0), containsString("SameSite=None"));
        assertThat(headers.get(1), containsString("_com.auth0.nonce.stateVal=nonceVal"));
    }

    @Test
    public void shouldSetNonceSameSiteCookieAndNoFallbackCookie() {
        TransientCookieStore.storeNonce(response, "nonceVal", "stateVal", SameSite.NONE, false, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));

        assertThat(headers.get(0), containsString("com.auth0.nonce.stateVal=nonceVal"));
    }

    // --- State retrieval tests (transaction-keyed) ---

    @Test
    public void shouldRetrieveTransactionKeyedStateCookie() {
        Cookie cookie = new Cookie("com.auth0.state.myState", "myState");
        request.setCookies(cookie);
        request.setParameter("state", "myState");

        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is("myState"));

        // Should delete the cookie
        Cookie[] cookies = response.getCookies();
        assertThat(cookies, is(notNullValue()));
        assertThat(cookies[0].getMaxAge(), is(0));
    }

    @Test
    public void shouldFallbackToLegacyFixedStateCookie() {
        // Legacy cookie (from v1 SDK or in-flight transaction during upgrade)
        Cookie cookie = new Cookie("com.auth0.state", "legacyState");
        request.setCookies(cookie);
        request.setParameter("state", "legacyState");

        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is("legacyState"));
    }

    @Test
    public void shouldPreferTransactionKeyedOverLegacy() {
        Cookie txCookie = new Cookie("com.auth0.state.txState", "txState");
        Cookie legacyCookie = new Cookie("com.auth0.state", "oldState");
        request.setCookies(txCookie, legacyCookie);
        request.setParameter("state", "txState");

        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is("txState"));
    }

    @Test
    public void shouldRemoveStateSameSiteCookieAndFallbackCookie() {
        Cookie cookie1 = new Cookie("com.auth0.state.123456", "123456");
        Cookie cookie2 = new Cookie("_com.auth0.state.123456", "123456");
        request.setCookies(cookie1, cookie2);
        request.setParameter("state", "123456");

        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is("123456"));

        Cookie[] cookies = response.getCookies();
        assertThat(cookies, is(notNullValue()));

        List<Cookie> cookieList = Arrays.asList(cookies);
        assertThat(cookieList.size(), is(2));

        assertThat(Arrays.asList(cookies), everyItem(HasPropertyWithValue.hasProperty("value", is(""))));
        assertThat(Arrays.asList(cookies), everyItem(HasPropertyWithValue.hasProperty("maxAge", is(0))));
    }

    @Test
    public void shouldReturnNullStateWhenNoCookies() {
        request.setParameter("state", "someState");
        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is(nullValue()));
    }

    @Test
    public void shouldReturnNullStateWhenNoStateParam() {
        // No state parameter in request → null
        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is(nullValue()));
    }

    @Test
    public void shouldReturnEmptyWhenNoStateCookie() {
        Cookie cookie1 = new Cookie("someCookie", "123456");
        request.setCookies(cookie1);
        request.setParameter("state", "someState");

        String state = TransientCookieStore.getState(request, response, null);
        assertThat(state, is(nullValue()));
    }

    @Test
    public void shouldRetrieveTransactionKeyedNonceCookie() {
        Cookie cookie = new Cookie("com.auth0.nonce.myState", "nonceValue");
        request.setCookies(cookie);

        String nonce = TransientCookieStore.getNonce(request, response, "myState", null);
        assertThat(nonce, is("nonceValue"));

        Cookie[] cookies = response.getCookies();
        assertThat(cookies, is(notNullValue()));
        assertThat(cookies[0].getMaxAge(), is(0));
    }

    @Test
    public void shouldFallbackToLegacyFixedNonceCookie() {
        Cookie cookie = new Cookie("com.auth0.nonce", "legacyNonce");
        request.setCookies(cookie);

        String nonce = TransientCookieStore.getNonce(request, response, "someState", null);
        assertThat(nonce, is("legacyNonce"));
    }

    @Test
    public void shouldRemoveNonceSameSiteCookieAndFallbackCookie() {
        Cookie cookie1 = new Cookie("com.auth0.nonce.stateVal", "nonceVal");
        Cookie cookie2 = new Cookie("_com.auth0.nonce.stateVal", "nonceVal");
        request.setCookies(cookie1, cookie2);

        String nonce = TransientCookieStore.getNonce(request, response, "stateVal", null);
        assertThat(nonce, is("nonceVal"));

        Cookie[] cookies = response.getCookies();
        assertThat(cookies, is(notNullValue()));

        List<Cookie> cookieList = Arrays.asList(cookies);
        assertThat(cookieList.size(), is(2));
        assertThat(Arrays.asList(cookies), everyItem(HasPropertyWithValue.hasProperty("value", is(""))));
        assertThat(Arrays.asList(cookies), everyItem(HasPropertyWithValue.hasProperty("maxAge", is(0))));
    }

    @Test
    public void shouldReturnNullNonceWhenNoCookies() {
        String nonce = TransientCookieStore.getNonce(request, response, "someState", null);
        assertThat(nonce, is(nullValue()));
    }

    @Test
    public void shouldReturnNullNonceWhenStateIsNull() {
        String nonce = TransientCookieStore.getNonce(request, response, null, null);
        assertThat(nonce, is(nullValue()));
    }

    @Test
    public void shouldReturnNullWhenNoNonceCookie() {
        Cookie cookie1 = new Cookie("someCookie", "123456");
        request.setCookies(cookie1);

        String nonce = TransientCookieStore.getNonce(request, response, "someState", null);
        assertThat(nonce, is(nullValue()));
    }

    @Test
    public void shouldIsolateMultipleTransactions() {
        // Simulate two tabs storing state cookies
        TransientCookieStore.storeState(response, "stateA", SameSite.LAX, false, false, null);
        TransientCookieStore.storeState(response, "stateB", SameSite.LAX, false, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers.get(0), containsString("com.auth0.state.stateA=stateA"));
        assertThat(headers.get(1), containsString("com.auth0.state.stateB=stateB"));
    }

    @Test
    public void shouldRetrieveCorrectStateForEachTransaction() {
        // Both transaction cookies exist
        Cookie cookieA = new Cookie("com.auth0.state.stateA", "stateA");
        Cookie cookieB = new Cookie("com.auth0.state.stateB", "stateB");
        request.setCookies(cookieA, cookieB);

        // Tab A callback
        request.setParameter("state", "stateA");
        String stateA = TransientCookieStore.getState(request, response, null);
        assertThat(stateA, is("stateA"));

        // Tab B callback (new request)
        MockHttpServletRequest requestB = new MockHttpServletRequest();
        MockHttpServletResponse responseB = new MockHttpServletResponse();
        requestB.setCookies(cookieA, cookieB);
        requestB.setParameter("state", "stateB");
        String stateB = TransientCookieStore.getState(requestB, responseB, null);
        assertThat(stateB, is("stateB"));
    }

    @Test
    public void shouldNotDeleteOtherTransactionCookies() {
        Cookie cookieA = new Cookie("com.auth0.state.stateA", "stateA");
        Cookie cookieB = new Cookie("com.auth0.state.stateB", "stateB");
        request.setCookies(cookieA, cookieB);
        request.setParameter("state", "stateA");

        TransientCookieStore.getState(request, response, null);

        // Only stateA's cookie should be deleted
        Cookie[] deletedCookies = response.getCookies();
        assertThat(deletedCookies.length, is(1));
        assertThat(deletedCookies[0].getName(), is("com.auth0.state.stateA"));
        assertThat(deletedCookies[0].getMaxAge(), is(0));
    }

    // --- Nonce multi-tab isolation tests ---

    @Test
    public void shouldIsolateMultipleNonceTransactionsOnRetrieval() {
        // Both nonce cookies exist (two concurrent tabs)
        Cookie nonceA = new Cookie("com.auth0.nonce.stateA", "nonceA");
        Cookie nonceB = new Cookie("com.auth0.nonce.stateB", "nonceB");
        request.setCookies(nonceA, nonceB);

        // Retrieve nonce for Tab A — should get nonceA without touching nonceB
        String resultA = TransientCookieStore.getNonce(request, response, "stateA", null);
        assertThat(resultA, is("nonceA"));

        // Only stateA's nonce cookie should be deleted
        Cookie[] deletedCookies = response.getCookies();
        assertThat(deletedCookies.length, is(1));
        assertThat(deletedCookies[0].getName(), is("com.auth0.nonce.stateA"));
        assertThat(deletedCookies[0].getMaxAge(), is(0));

        // Tab B can still retrieve its nonce independently (new request)
        MockHttpServletRequest requestB = new MockHttpServletRequest();
        MockHttpServletResponse responseB = new MockHttpServletResponse();
        requestB.setCookies(nonceA, nonceB);

        String resultB = TransientCookieStore.getNonce(requestB, responseB, "stateB", null);
        assertThat(resultB, is("nonceB"));
    }

    @Test
    public void shouldPreferTransactionKeyedNonceOverLegacyAndNotDeleteLegacy() {
        Cookie txCookie = new Cookie("com.auth0.nonce.stateA", "txNonce");
        Cookie legacyCookie = new Cookie("com.auth0.nonce", "legacyNonce");
        request.setCookies(txCookie, legacyCookie);

        String nonce = TransientCookieStore.getNonce(request, response, "stateA", null);
        assertThat(nonce, is("txNonce"));

        // Transaction-keyed cookie was consumed; legacy cookie should NOT be deleted
        // (it may belong to another in-flight flow upgrading from v1)
        Cookie[] deletedCookies = response.getCookies();
        assertThat(deletedCookies.length, is(1));
        assertThat(deletedCookies[0].getName(), is("com.auth0.nonce.stateA"));
    }

    @Test
    public void shouldRetrieveCorrectStateAndNonceForEachTabEndToEnd() {
        // Simulate two concurrent login flows storing state + nonce
        MockHttpServletResponse storeResponse = new MockHttpServletResponse();
        TransientCookieStore.storeState(storeResponse, "stateA", SameSite.LAX, false, false, null);
        TransientCookieStore.storeNonce(storeResponse, "nonceA", "stateA", SameSite.LAX, false, false, null);
        TransientCookieStore.storeState(storeResponse, "stateB", SameSite.LAX, false, false, null);
        TransientCookieStore.storeNonce(storeResponse, "nonceB", "stateB", SameSite.LAX, false, false, null);

        // Tab A callback
        MockHttpServletRequest requestA = new MockHttpServletRequest();
        MockHttpServletResponse responseA = new MockHttpServletResponse();
        requestA.setCookies(
                new Cookie("com.auth0.state.stateA", "stateA"),
                new Cookie("com.auth0.nonce.stateA", "nonceA"),
                new Cookie("com.auth0.state.stateB", "stateB"),
                new Cookie("com.auth0.nonce.stateB", "nonceB")
        );
        requestA.setParameter("state", "stateA");

        String stateA = TransientCookieStore.getState(requestA, responseA, null);
        String nonceA = TransientCookieStore.getNonce(requestA, responseA, "stateA", null);
        assertThat(stateA, is("stateA"));
        assertThat(nonceA, is("nonceA"));

        // Tab B callback
        MockHttpServletRequest requestB = new MockHttpServletRequest();
        MockHttpServletResponse responseB = new MockHttpServletResponse();
        requestB.setCookies(
                new Cookie("com.auth0.state.stateA", "stateA"),
                new Cookie("com.auth0.nonce.stateA", "nonceA"),
                new Cookie("com.auth0.state.stateB", "stateB"),
                new Cookie("com.auth0.nonce.stateB", "nonceB")
        );
        requestB.setParameter("state", "stateB");

        String stateB = TransientCookieStore.getState(requestB, responseB, null);
        String nonceB = TransientCookieStore.getNonce(requestB, responseB, "stateB", null);
        assertThat(stateB, is("stateB"));
        assertThat(nonceB, is("nonceB"));

        // Verify Tab A's retrieval didn't affect Tab B's cookies
        Cookie[] deletedByA = responseA.getCookies();
        for (Cookie c : deletedByA) {
            assertThat(c.getName(), not(containsString("stateB")));
        }
    }

    // --- Origin domain tests ---

    private static final String TEST_SECRET = "testClientSecret123";
    private static final String TEST_DOMAIN = "tenant-a.auth0.com";
    private static final String TEST_STATE = "abc123state";

    @Test
    public void shouldStoreSignedOriginDomainCookie() {
        TransientCookieStore.storeSignedOriginDomain(response, TEST_DOMAIN, TEST_STATE,
                SameSite.LAX, null, false, TEST_SECRET);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));
        String header = headers.get(0);
        assertThat(header, containsString("com.auth0.origin_domain." + TEST_STATE + "="));
        assertThat(header, containsString("SameSite=Lax"));
        assertThat(header, containsString("HttpOnly"));
    }

    @Test
    public void shouldStoreSignedOriginDomainWithSameSiteNone() {
        TransientCookieStore.storeSignedOriginDomain(response, TEST_DOMAIN, TEST_STATE,
                SameSite.NONE, null, false, TEST_SECRET);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2)); // primary + legacy fallback
        assertThat(headers.get(0), containsString("SameSite=None"));
        assertThat(headers.get(0), containsString("Secure"));
    }

    @Test
    public void shouldRetrieveAndVerifySignedOriginDomain() {
        String signedValue = SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET);
        Cookie cookie = new Cookie("com.auth0.origin_domain." + TEST_STATE, signedValue);
        request.setCookies(cookie);

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, TEST_STATE, TEST_SECRET, null);
        assertThat(domain, is(TEST_DOMAIN));
    }

    @Test
    public void shouldReturnNullForTamperedOriginDomain() {
        Cookie cookie = new Cookie("com.auth0.origin_domain." + TEST_STATE,
                "evil.auth0.com|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        request.setCookies(cookie);

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, TEST_STATE, TEST_SECRET, null);
        assertThat(domain, is(nullValue()));
    }

    @Test
    public void shouldReturnNullForMissingOriginDomainCookie() {
        String domain = TransientCookieStore.getSignedOriginDomain(request, response, TEST_STATE, TEST_SECRET, null);
        assertThat(domain, is(nullValue()));
    }

    @Test
    public void shouldReturnNullForWrongSecret() {
        String signedValue = SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET);
        Cookie cookie = new Cookie("com.auth0.origin_domain." + TEST_STATE, signedValue);
        request.setCookies(cookie);

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, TEST_STATE, "wrong-secret", null);
        assertThat(domain, is(nullValue()));
    }

    @Test
    public void shouldReturnNullForWrongState() {
        String signedValue = SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET);
        Cookie cookie = new Cookie("com.auth0.origin_domain.different-state", signedValue);
        request.setCookies(cookie);

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, "different-state", TEST_SECRET, null);
        assertThat(domain, is(nullValue()));
    }

    @Test
    public void shouldDeleteOriginDomainCookieAfterReading() {
        String signedValue = SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET);
        Cookie cookie = new Cookie("com.auth0.origin_domain." + TEST_STATE, signedValue);
        request.setCookies(cookie);

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, TEST_STATE, TEST_SECRET, null);
        assertThat(domain, is(TEST_DOMAIN));

        Cookie[] responseCookies = response.getCookies();
        assertThat(responseCookies, is(notNullValue()));
        boolean foundDeleted = false;
        for (Cookie c : responseCookies) {
            if (c.getName().equals("com.auth0.origin_domain." + TEST_STATE)) {
                assertThat(c.getMaxAge(), is(0));
                assertThat(c.getValue(), is(""));
                foundDeleted = true;
            }
        }
        assertThat(foundDeleted, is(true));
    }

    @Test
    public void shouldStoreAndRetrieveSignedOriginDomainEndToEnd() {
        TransientCookieStore.storeSignedOriginDomain(response, TEST_DOMAIN, TEST_STATE,
                SameSite.LAX, null, false, TEST_SECRET);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));

        String header = headers.get(0);
        String cookieValue = header.split(";")[0].split("=", 2)[1];

        Cookie cookie = new Cookie("com.auth0.origin_domain." + TEST_STATE, cookieValue);

        MockHttpServletRequest callbackRequest = new MockHttpServletRequest();
        MockHttpServletResponse callbackResponse = new MockHttpServletResponse();
        callbackRequest.setCookies(cookie);

        String domain = TransientCookieStore.getSignedOriginDomain(callbackRequest, callbackResponse, TEST_STATE, TEST_SECRET, null);
        assertThat(domain, is(TEST_DOMAIN));
    }

    @Test
    public void shouldKeepOriginDomainOfConcurrentTransactionsSeparate() {
        TransientCookieStore.storeSignedOriginDomain(response, "tenant-a.auth0.com", "stateA",
                SameSite.LAX, null, false, TEST_SECRET);
        TransientCookieStore.storeSignedOriginDomain(response, "tenant-b.auth0.com", "stateB",
                SameSite.LAX, null, false, TEST_SECRET);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers.get(0), startsWith("com.auth0.origin_domain.stateA="));
        assertThat(headers.get(1), startsWith("com.auth0.origin_domain.stateB="));

        request.setCookies(
                new Cookie("com.auth0.origin_domain.stateA", SignedCookieUtils.sign("tenant-a.auth0.com", "stateA", TEST_SECRET)),
                new Cookie("com.auth0.origin_domain.stateB", SignedCookieUtils.sign("tenant-b.auth0.com", "stateB", TEST_SECRET)));

        assertThat(TransientCookieStore.getSignedOriginDomain(request, response, "stateA", TEST_SECRET, null), is("tenant-a.auth0.com"));
        assertThat(TransientCookieStore.getSignedOriginDomain(request, response, "stateB", TEST_SECRET, null), is("tenant-b.auth0.com"));
    }

    @Test
    public void shouldNotTouchOriginDomainOfAnotherTransaction() {
        request.setCookies(new Cookie("com.auth0.origin_domain." + TEST_STATE,
                SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET)));

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, "forged-state", TEST_SECRET, null);

        assertThat(domain, is(nullValue()));
        assertThat(response.getCookies().length, is(0));
    }

    @Test
    public void shouldNotFallBackToFixedNameOriginDomainCookie() {
        Cookie legacy = new Cookie("com.auth0.origin_domain", SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET));
        request.setCookies(legacy);

        String domain = TransientCookieStore.getSignedOriginDomain(request, response, TEST_STATE, TEST_SECRET, null);

        assertThat(domain, is(nullValue()));
        assertThat(response.getCookies().length, is(0));
    }

    @Test
    public void shouldReturnNullOriginDomainForNullState() {
        request.setCookies(new Cookie("com.auth0.origin_domain." + TEST_STATE,
                SignedCookieUtils.sign(TEST_DOMAIN, TEST_STATE, TEST_SECRET)));

        assertThat(TransientCookieStore.getSignedOriginDomain(request, response, null, TEST_SECRET, null), is(nullValue()));
        assertThat(response.getCookies().length, is(0));
    }

    @Test
    public void shouldSetConfiguredPathOnLegacyFallbackCookie() {
        TransientCookieStore.storeCodeVerifier(response, "verifierVal", "stateVal", TEST_SECRET,
                SameSite.NONE, true, false, "/");

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers.get(0), startsWith("com.auth0.code_verifier.stateVal="));
        assertThat(headers.get(0), containsString("Path=/"));
        assertThat(headers.get(1), startsWith("_com.auth0.code_verifier.stateVal="));
        assertThat(headers.get(1), containsString("Path=/"));
    }

    @Test
    public void shouldNotSetPathOnLegacyFallbackCookieWhenNoneConfigured() {
        TransientCookieStore.storeCodeVerifier(response, "verifierVal", "stateVal", TEST_SECRET,
                SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers.get(1), startsWith("_com.auth0.code_verifier.stateVal="));
        assertThat(headers.get(1), not(containsString("Path=")));
    }

    @Test
    public void shouldSetCodeVerifierCookieWithTransactionKey() {
        TransientCookieStore.storeCodeVerifier(response, "verifierVal", "stateVal", TEST_SECRET, SameSite.LAX, false, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(1));
        assertThat(headers.get(0), containsString("com.auth0.code_verifier.stateVal=verifierVal"));
    }

    @Test
    public void shouldNotSetCodeVerifierCookieIfStateIsNull() {
        TransientCookieStore.storeCodeVerifier(response, "verifierVal", null, TEST_SECRET, SameSite.LAX, false, false, null);

        assertThat(response.getHeaders("Set-Cookie").size(), is(0));
    }

    @Test
    public void shouldNotSetCodeVerifierCookieIfVerifierIsNull() {
        TransientCookieStore.storeCodeVerifier(response, null, "stateVal", TEST_SECRET, SameSite.LAX, false, false, null);

        assertThat(response.getHeaders("Set-Cookie").size(), is(0));
    }

    @Test
    public void shouldSetCodeVerifierSameSiteNoneAndLegacyFallbackCookie() {
        TransientCookieStore.storeCodeVerifier(response, "verifierVal", "stateVal", TEST_SECRET, SameSite.NONE, true, false, null);

        List<String> headers = response.getHeaders("Set-Cookie");
        assertThat(headers.size(), is(2));
        assertThat(headers.get(0), containsString("com.auth0.code_verifier.stateVal=verifierVal"));
        assertThat(headers.get(0), containsString("SameSite=None"));
        assertThat(headers.get(1), containsString("_com.auth0.code_verifier.stateVal=verifierVal"));
    }

    @Test
    public void shouldGetAndRemoveCodeVerifier() {
        request.setCookies(new Cookie("com.auth0.code_verifier.s1", signedVerifier("v1", "s1")));

        String verifier = TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null);
        assertThat(verifier, is("v1"));

        Cookie deleted = response.getCookie("com.auth0.code_verifier.s1");
        assertThat(deleted, is(notNullValue()));
        assertThat(deleted.getMaxAge(), is(0));
    }

    @Test
    public void shouldGetCodeVerifierFromLegacyFallbackCookie() {
        request.setCookies(new Cookie("_com.auth0.code_verifier.s1", signedVerifier("v1", "s1")));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is("v1"));
    }

    @Test
    public void shouldKeepVerifiersIsolatedPerState() {
        request.setCookies(
                new Cookie("com.auth0.code_verifier.tabA", signedVerifier("vA", "tabA")),
                new Cookie("com.auth0.code_verifier.tabB", signedVerifier("vB", "tabB")));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "tabB", TEST_SECRET, null), is("vB"));
        assertThat(response.getCookie("com.auth0.code_verifier.tabA"), is(nullValue()));
    }

    @Test
    public void shouldNotFallBackToFixedNameCodeVerifierCookie() {
        request.setCookies(new Cookie("com.auth0.code_verifier", "v1"));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is(nullValue()));
    }

    @Test
    public void shouldReturnNullCodeVerifierWhenStateIsNull() {
        request.setCookies(new Cookie("com.auth0.code_verifier.s1", signedVerifier("v1", "s1")));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, null, TEST_SECRET, null), is(nullValue()));
    }

    @Test
    public void shouldReturnNullCodeVerifierWhenNoCookie() {
        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is(nullValue()));
    }

    @Test
    public void shouldStoreCodeVerifierSignedAndBoundToState() throws Exception {
        TransientCookieStore.storeCodeVerifier(response, "verifierVal", "stateVal", TEST_SECRET, SameSite.LAX, false, false, null);

        String expected = URLEncoder.encode(SignedCookieUtils.sign("verifierVal", "stateVal", TEST_SECRET), "UTF-8");
        assertThat(response.getHeaders("Set-Cookie").get(0), containsString("com.auth0.code_verifier.stateVal=" + expected + ";"));
    }

    @Test
    public void shouldRejectUnsignedCodeVerifier() {
        request.setCookies(new Cookie("com.auth0.code_verifier.s1", "v1"));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is(nullValue()));
        assertThat(response.getCookie("com.auth0.code_verifier.s1").getMaxAge(), is(0));
    }

    @Test
    public void shouldRejectTamperedCodeVerifier() {
        String tampered = signedVerifier("v1", "s1").replaceFirst("^v1", "attacker");
        request.setCookies(new Cookie("com.auth0.code_verifier.s1", tampered));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is(nullValue()));
    }

    @Test
    public void shouldRejectCodeVerifierSignedForAnotherState() {
        request.setCookies(new Cookie("com.auth0.code_verifier.s1", signedVerifier("v1", "s2")));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is(nullValue()));
    }

    @Test
    public void shouldRejectCodeVerifierSignedWithAnotherSecret() {
        request.setCookies(new Cookie("com.auth0.code_verifier.s1", SignedCookieUtils.sign("v1", "s1", "otherSecret")));

        assertThat(TransientCookieStore.getCodeVerifier(request, response, "s1", TEST_SECRET, null), is(nullValue()));
    }

    @Test
    public void shouldDeleteCookiesWithConfiguredPath() {
        request.setParameter("state", "s1");
        request.setCookies(
                new Cookie("com.auth0.state.s1", "s1"),
                new Cookie("_com.auth0.state.s1", "s1"));

        TransientCookieStore.getState(request, response, "/");

        assertThat(response.getCookie("com.auth0.state.s1").getPath(), is("/"));
        assertThat(response.getCookie("_com.auth0.state.s1").getPath(), is("/"));
    }

    @Test
    public void shouldDeleteCookiesWithoutPathWhenNoneConfigured() {
        request.setParameter("state", "s1");
        request.setCookies(new Cookie("com.auth0.state.s1", "s1"));

        TransientCookieStore.getState(request, response, null);

        assertThat(response.getCookie("com.auth0.state.s1").getPath(), is(nullValue()));
    }

    private static String signedVerifier(String verifier, String state) {
        return SignedCookieUtils.sign(verifier, state, TEST_SECRET);
    }
}
