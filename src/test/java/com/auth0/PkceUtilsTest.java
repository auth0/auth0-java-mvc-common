package com.auth0;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.not;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class PkceUtilsTest {

    @Test
    public void shouldGenerateChallengeMatchingRfc7636AppendixB() {
        assertThat(PkceUtils.generateCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                is("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }

    @Test
    public void shouldGenerateRfcCompliantVerifier() {
        String verifier = PkceUtils.generateCodeVerifier();
        assertThat(verifier.length(), is(43));
        assertThat(verifier.matches("[A-Za-z0-9\\-._~]+"), is(true));
    }

    @Test
    public void shouldGenerateDistinctVerifiers() {
        assertThat(PkceUtils.generateCodeVerifier(), not(PkceUtils.generateCodeVerifier()));
    }

    @Test
    public void shouldThrowOnNullVerifier() {
        assertThrows(IllegalArgumentException.class, () -> PkceUtils.generateCodeChallenge(null));
    }

    @Test
    public void shouldBuildTransactionCodeVerifierKey() {
        assertThat(StorageUtils.transactionCodeVerifierKey("abc"), is("com.auth0.code_verifier.abc"));
    }
}
