package com.auth0;

import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.JwkProviderBuilder;
import com.auth0.jwk.UrlJwkProvider;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import jakarta.servlet.http.Cookie;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Drives {@link AuthenticationController#handle(jakarta.servlet.http.HttpServletRequest, jakarta.servlet.http.HttpServletResponse)}
 * with a {@link JwkProvider} configured, against a JWKS served over HTTP by a local server. The key set always holds
 * the RSA key that signs the ID tokens, and optionally a key with {@code kty: AKP} and a key with an unrecognised
 * {@code kty}, in every order. ID token signatures must still be verified (and bad ones rejected) whatever the key
 * set contains.
 */
public class JwksKeyListTest {

    private static final String CLIENT_ID = "testClientId";
    private static final String CLIENT_SECRET = "testClientSecret";
    private static final String STATE = "state-123";
    private static final String RSA_KID = "rsa-1";
    private static final String AKP_KID = "akp-1";
    private static final String UNKNOWN_KID = "unknown-1";

    private static final String[] PROVIDERS = {"UrlJwkProvider", "JwkProviderBuilder"};

    private static KeyPair signingKey;
    private static KeyPair otherKey;
    private static HttpServer server;
    private static String baseUrl;

    // Written by the test thread before each request, read by the server threads.
    private static volatile String jwksBody;
    private static volatile String tokenEndpointIdToken;

    @BeforeAll
    public static void startServer() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signingKey = generator.generateKeyPair();
        otherKey = generator.generateKeyPair();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/.well-known/jwks.json", exchange -> respond(exchange, jwksBody));
        server.createContext("/oauth/token", exchange -> {
            drain(exchange.getRequestBody());
            respond(exchange, "{\"access_token\":\"access-token\",\"id_token\":\"" + tokenEndpointIdToken
                    + "\",\"token_type\":\"Bearer\",\"expires_in\":86400}");
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterAll
    public static void stopServer() {
        server.stop(0);
    }

    @BeforeEach
    public void resetServer() {
        jwksBody = null;
        tokenEndpointIdToken = null;
    }

    static Stream<Arguments> keyLists() {
        List<List<String>> orders = new ArrayList<>();
        orders.add(Collections.singletonList("RSA"));
        for (String first : new String[]{"RSA", "AKP", "UNKNOWN"}) {
            for (String second : new String[]{"RSA", "AKP", "UNKNOWN"}) {
                for (String third : new String[]{"RSA", "AKP", "UNKNOWN"}) {
                    if (!first.equals(second) && !first.equals(third) && !second.equals(third)) {
                        orders.add(Arrays.asList(first, second, third));
                    }
                }
            }
        }
        List<Arguments> arguments = new ArrayList<>();
        for (String provider : PROVIDERS) {
            for (List<String> order : orders) {
                arguments.add(Arguments.of(provider, String.join(",", order)));
            }
        }
        return arguments.stream();
    }

    @ParameterizedTest(name = "{0}, JWKS order {1}")
    @MethodSource("keyLists")
    public void shouldAcceptIdTokenSignedWithTheRsaKey(String provider, String order) throws Exception {
        String idToken = rs256IdToken(signingKey, RSA_KID);

        Tokens tokens = handleCallback(provider, order, idToken);

        assertEquals(idToken, tokens.getIdToken());
        assertEquals(issuer(), tokens.getIssuer());
    }

    @ParameterizedTest(name = "{0}, JWKS order {1}")
    @MethodSource("keyLists")
    public void shouldRejectTamperedIdToken(String provider, String order) throws Exception {
        String idToken = tamperWithPayload(rs256IdToken(signingKey, RSA_KID));

        assertRejected(provider, order, idToken);
    }

    @ParameterizedTest(name = "{0}, JWKS order {1}")
    @MethodSource("keyLists")
    public void shouldRejectIdTokenSignedByAnotherRsaKey(String provider, String order) throws Exception {
        // Same kid as the key in the JWKS, but signed with a different RSA private key.
        String idToken = rs256IdToken(otherKey, RSA_KID);

        assertRejected(provider, order, idToken);
    }

    @ParameterizedTest(name = "{0}, JWKS order {1}")
    @MethodSource("keyLists")
    public void shouldRejectIdTokenWithMlDsa65AlgorithmAndPlaceholderSignature(String provider, String order) throws Exception {
        String idToken = mlDsa65IdTokenWithPlaceholderSignature();

        assertRejected(provider, order, idToken);
    }

    // --- helpers ---

    private void assertRejected(String provider, String order, String idToken) throws Exception {
        IdentityVerificationException exception = assertThrows(IdentityVerificationException.class,
                () -> handleCallback(provider, order, idToken));
        assertEquals(IdentityVerificationException.JWT_VERIFICATION_ERROR, exception.getCode());
    }

    /**
     * Runs the login redirect and then the callback through the public {@link AuthenticationController} API, so that
     * the state cookie and the signed origin domain cookie that the callback relies on are set by the SDK itself.
     */
    private Tokens handleCallback(String providerName, String order, String idToken) throws Exception {
        jwksBody = jwks(order);
        tokenEndpointIdToken = idToken;

        AuthenticationController controller = AuthenticationController.newBuilder(baseUrl, CLIENT_ID, CLIENT_SECRET)
                .withJwkProvider(jwkProvider(providerName))
                .build();

        MockHttpServletRequest loginRequest = new MockHttpServletRequest("GET", "/login");
        MockHttpServletResponse loginResponse = new MockHttpServletResponse();
        controller.buildAuthorizeUrl(loginRequest, loginResponse, "https://redirect.to/callback")
                .withState(STATE)
                .build();

        MockHttpServletRequest callbackRequest = new MockHttpServletRequest("GET", "/callback");
        callbackRequest.setParameter("code", "authorization-code");
        callbackRequest.setParameter("state", STATE);
        callbackRequest.setCookies(cookiesFrom(loginResponse));
        return controller.handle(callbackRequest, new MockHttpServletResponse());
    }

    private static Cookie[] cookiesFrom(MockHttpServletResponse response) {
        List<Cookie> cookies = new ArrayList<>();
        for (String header : response.getHeaders("Set-Cookie")) {
            String nameAndValue = header.split(";", 2)[0];
            int separator = nameAndValue.indexOf('=');
            cookies.add(new Cookie(nameAndValue.substring(0, separator), nameAndValue.substring(separator + 1)));
        }
        return cookies.toArray(new Cookie[0]);
    }

    private static JwkProvider jwkProvider(String name) throws Exception {
        URL jwksUrl = new URL(baseUrl + "/.well-known/jwks.json");
        return "UrlJwkProvider".equals(name) ? new UrlJwkProvider(jwksUrl) : new JwkProviderBuilder(jwksUrl).build();
    }

    private static String issuer() {
        return baseUrl + "/";
    }

    private static String jwks(String order) {
        List<String> keys = new ArrayList<>();
        for (String key : order.split(",")) {
            switch (key) {
                case "RSA":
                    RSAPublicKey publicKey = (RSAPublicKey) signingKey.getPublic();
                    keys.add("{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"" + RSA_KID
                            + "\",\"n\":\"" + base64Url(unsigned(publicKey.getModulus())) + "\",\"e\":\""
                            + base64Url(unsigned(publicKey.getPublicExponent())) + "\"}");
                    break;
                case "AKP":
                    // Placeholder public key bytes: the key is only there to be parsed (or skipped) by the JWKS client.
                    byte[] placeholderPublicKey = new byte[1952];
                    Arrays.fill(placeholderPublicKey, (byte) 7);
                    keys.add("{\"kty\":\"AKP\",\"use\":\"sig\",\"alg\":\"ML-DSA-65\",\"kid\":\"" + AKP_KID
                            + "\",\"pub\":\"" + base64Url(placeholderPublicKey) + "\"}");
                    break;
                default:
                    keys.add("{\"kty\":\"FUTURE\",\"use\":\"sig\",\"alg\":\"FUTURE-1\",\"kid\":\"" + UNKNOWN_KID
                            + "\",\"foo\":\"bar\"}");
            }
        }
        return "{\"keys\":[" + String.join(",", keys) + "]}";
    }

    private static String rs256IdToken(KeyPair keyPair, String kid) {
        Date now = new Date();
        return JWT.create()
                .withKeyId(kid)
                .withIssuer(issuer())
                .withSubject("auth0|user-1")
                .withAudience(CLIENT_ID)
                .withIssuedAt(now)
                .withExpiresAt(new Date(now.getTime() + 3600_000))
                .sign(Algorithm.RSA256((RSAPublicKey) keyPair.getPublic(), (RSAPrivateKey) keyPair.getPrivate()));
    }

    /** Changes the subject in the payload and keeps the original header and signature. */
    private static String tamperWithPayload(String token) {
        String[] parts = token.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                .replace("auth0|user-1", "auth0|user-2");
        return parts[0] + "." + base64Url(payload.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
    }

    /** A token whose header claims ML-DSA-65. The signature is a placeholder, not a real ML-DSA signature. */
    private static String mlDsa65IdTokenWithPlaceholderSignature() {
        long now = System.currentTimeMillis() / 1000;
        String header = "{\"alg\":\"ML-DSA-65\",\"typ\":\"JWT\",\"kid\":\"" + AKP_KID + "\"}";
        String payload = "{\"iss\":\"" + issuer() + "\",\"sub\":\"auth0|user-1\",\"aud\":\"" + CLIENT_ID
                + "\",\"iat\":" + now + ",\"exp\":" + (now + 3600) + "}";
        byte[] placeholderSignature = new byte[64];
        Arrays.fill(placeholderSignature, (byte) 1);
        return base64Url(header.getBytes(StandardCharsets.UTF_8)) + "."
                + base64Url(payload.getBytes(StandardCharsets.UTF_8)) + "." + base64Url(placeholderSignature);
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        return bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void drain(InputStream in) throws IOException {
        byte[] buffer = new byte[1024];
        while (in.read(buffer) != -1) {
            // discard
        }
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
