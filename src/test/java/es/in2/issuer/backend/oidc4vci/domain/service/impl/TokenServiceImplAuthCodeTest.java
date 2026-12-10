package es.in2.issuer.backend.oidc4vci.domain.service.impl;

import es.in2.issuer.backend.apiclient.domain.service.ApiClientAuthenticationService;
import es.in2.issuer.backend.oidc4vci.domain.exception.OAuthTokenException;
import es.in2.issuer.backend.oidc4vci.domain.model.AuthorizationCodeData;
import es.in2.issuer.backend.oidc4vci.domain.model.ClientAttestationHeaders;
import es.in2.issuer.backend.shared.domain.service.ClientAttestationValidationService;
import es.in2.issuer.backend.shared.infrastructure.service.NoOpAuditTrailAdapter;
import es.in2.issuer.backend.oidc4vci.domain.model.TokenRequest;
import es.in2.issuer.backend.oidc4vci.domain.model.port.Oid4vciProfilePort;
import es.in2.issuer.backend.oidc4vci.infrastructure.config.Oid4vciProfileProperties;
import es.in2.issuer.backend.shared.domain.model.dto.IssuanceIdAndRefreshToken;
import es.in2.issuer.backend.shared.domain.model.dto.IssuanceIdAndTxCode;
import es.in2.issuer.backend.shared.domain.service.IssuanceService;
import es.in2.issuer.backend.shared.domain.service.DpopValidationService;
import es.in2.issuer.backend.shared.domain.service.JWTService;
import es.in2.issuer.backend.shared.domain.service.PkceVerifier;
import es.in2.issuer.backend.shared.domain.service.RefreshTokenService;
import es.in2.issuer.backend.shared.infrastructure.config.IssuanceMetrics;
import es.in2.issuer.backend.shared.domain.spi.TransientStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TokenServiceImplAuthCodeTest {

    private static final String TOKEN_ENDPOINT_URI = "https://issuer/token";

    @Mock
    private TransientStore<IssuanceIdAndTxCode> txCodeCacheStore;
    @Mock
    private TransientStore<IssuanceIdAndRefreshToken> refreshTokenCacheStore;
    @Mock
    private TransientStore<AuthorizationCodeData> authorizationCodeCacheStore;
    @Mock
    private JWTService jwtService;
    @Mock
    private RefreshTokenService refreshTokenService;
    @Mock
    private IssuanceService issuanceService;
    @Mock
    private PkceVerifier pkceVerifier;
    @Mock
    private DpopValidationService dpopValidationService;
    @Mock
    private Oid4vciProfilePort profileProperties;
    @Mock
    private IssuanceMetrics issuanceMetrics;
    @Mock
    private TransientStore<String> issuerStateCacheStore;
    @Mock
    private ApiClientAuthenticationService apiClientAuthenticationService;
    @Mock
    private ClientAttestationValidationService clientAttestationValidationService;

    private static final ClientAttestationHeaders NO_CLIENT_ATTESTATION =
            new ClientAttestationHeaders(null, null);

    private TokenServiceImpl tokenService;

    @BeforeEach
    void setUp() {
        tokenService = new TokenServiceImpl(
                txCodeCacheStore,
                refreshTokenCacheStore,
                authorizationCodeCacheStore,
                jwtService,
                refreshTokenService,

                issuanceService,
                pkceVerifier,
                dpopValidationService,
                profileProperties,
                issuanceMetrics,
                issuerStateCacheStore,
                apiClientAuthenticationService,
                clientAttestationValidationService,
                new NoOpAuditTrailAdapter(false)
        );
    }

    private TokenRequest authCodeRequest(String code, String redirectUri, String codeVerifier) {
        return TokenRequest.builder()
                .grantType("authorization_code")
                .code(code)
                .redirectUri(redirectUri)
                .codeVerifier(codeVerifier)
                .build();
    }

    // --- RFC 6749 4.1.3: the code must be bound to the client redeeming it ---

    private static final ClientAttestationHeaders WALLET_ATTESTATION =
            new ClientAttestationHeaders("wia-jwt", "wia-pop-jwt");

    private Oid4vciProfileProperties.AuthorizationCodeProperties noClientAuthProfile() {
        return new Oid4vciProfileProperties.AuthorizationCodeProperties(
                false, true, List.of("S256"),
                false, List.of("ES256"),
                "none", false
        );
    }

    private Oid4vciProfileProperties.AuthorizationCodeProperties attestationProfile() {
        return new Oid4vciProfileProperties.AuthorizationCodeProperties(
                false, true, List.of("S256"),
                false, List.of("ES256"),
                "attest_jwt_client_auth", false
        );
    }

    private AuthorizationCodeData codeIssuedTo(String clientId) {
        return AuthorizationCodeData.builder()
                .clientId(clientId)
                .redirectUri("https://wallet/callback")
                .codeChallenge("challenge")
                .codeChallengeMethod("S256")
                .issuerState("issuer-state-1")
                .build();
    }

    @Test
    void exchangeToken_authCode_attestedClientMatchesTheCodeOwner_issuesToken() {
        when(authorizationCodeCacheStore.get("auth-code-123")).thenReturn(Mono.just(codeIssuedTo("https://wallet.example/instance")));
        when(authorizationCodeCacheStore.delete("auth-code-123")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(attestationProfile());
        when(clientAttestationValidationService.validateHeaders("wia-jwt", "wia-pop-jwt", "https://issuer"))
                .thenReturn("https://wallet.example/instance");
        doNothing().when(pkceVerifier).verifyS256("verifier", "challenge");
        when(issuerStateCacheStore.get("issuer-state-1")).thenReturn(Mono.just("issuance-id-1"));
        when(jwtService.issueJWT(anyString())).thenReturn("signed-jwt-token");

        TokenRequest request = authCodeRequest("auth-code-123", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, WALLET_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .assertNext(response -> assertEquals("signed-jwt-token", response.accessToken()))
                .verifyComplete();
    }

    @Test
    void exchangeToken_authCode_redeemedByAnotherClient_returnsInvalidGrant() {
        when(authorizationCodeCacheStore.get("auth-code-123")).thenReturn(Mono.just(codeIssuedTo("https://wallet.example/instance")));
        when(authorizationCodeCacheStore.delete("auth-code-123")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(attestationProfile());
        when(clientAttestationValidationService.validateHeaders("wia-jwt", "wia-pop-jwt", "https://issuer"))
                .thenReturn("https://attacker.example/instance");

        TokenRequest request = authCodeRequest("auth-code-123", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, WALLET_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorSatisfies(error -> {
                    OAuthTokenException ex = assertInstanceOf(OAuthTokenException.class, error);
                    assertEquals("invalid_grant", ex.getErrorCode());
                    assertEquals("authorization code was not issued to this client", ex.getMessage());
                })
                .verify();

        // the issuance is never resolved: the request dies before the issuer_state lookup
        verifyNoInteractions(issuerStateCacheStore);
    }

    @Test
    void exchangeToken_authCode_attestationMissingUnderAttestationProfile_returnsInvalidClient() {
        when(profileProperties.authorizationCode()).thenReturn(attestationProfile());
        when(clientAttestationValidationService.validateHeaders(isNull(), isNull(), eq("https://issuer")))
                .thenThrow(new IllegalArgumentException("Missing OAuth-Client-Attestation header"));

        TokenRequest request = authCodeRequest("auth-code-123", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorSatisfies(error -> {
                    OAuthTokenException ex = assertInstanceOf(OAuthTokenException.class, error);
                    assertEquals("invalid_client", ex.getErrorCode());
                })
                .verify();

        // the code is never even looked up, let alone consumed
        verifyNoInteractions(authorizationCodeCacheStore);
    }

    @Test
    void exchangeToken_authCode_nonAttestationProfile_skipsClientAuthentication() {
        // A profile that does not use attestation-based client auth must not start demanding
        // the headers - the pre-existing wallet flows have none.
        when(authorizationCodeCacheStore.get("auth-code-123")).thenReturn(Mono.just(codeIssuedTo("some-other-client")));
        when(authorizationCodeCacheStore.delete("auth-code-123")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(new Oid4vciProfileProperties.AuthorizationCodeProperties(
                false, true, List.of("S256"), false, List.of("ES256"), "none", false));
        doNothing().when(pkceVerifier).verifyS256("verifier", "challenge");
        when(issuerStateCacheStore.get("issuer-state-1")).thenReturn(Mono.just("issuance-id-1"));
        when(jwtService.issueJWT(anyString())).thenReturn("signed-jwt-token");

        TokenRequest request = authCodeRequest("auth-code-123", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .assertNext(response -> assertEquals("signed-jwt-token", response.accessToken()))
                .verifyComplete();

        verifyNoInteractions(clientAttestationValidationService);
    }

    @Test
    void exchangeToken_authCode_shouldReturnBearerTokenWithPkce() {
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .codeChallenge("challenge")
                .codeChallengeMethod("S256")
                .issuerState("issuer-state-1")
                .build();

        var authCodeProps = new Oid4vciProfileProperties.AuthorizationCodeProperties(
                false, true, List.of("S256"),
                false, List.of("ES256"),
                "none", false
        );

        when(authorizationCodeCacheStore.get("auth-code-123")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("auth-code-123")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(authCodeProps);
        doNothing().when(pkceVerifier).verifyS256("verifier", "challenge");
        when(issuerStateCacheStore.get("issuer-state-1")).thenReturn(Mono.just("issuance-id-1"));
        when(jwtService.issueJWT(anyString())).thenReturn("signed-jwt-token");

        TokenRequest request = authCodeRequest("auth-code-123", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .assertNext(response -> {
                    assertEquals("signed-jwt-token", response.accessToken());
                    assertEquals("bearer", response.tokenType());
                    assertTrue(response.expiresIn() > 0);
                    assertNull(response.refreshToken());
                })
                .verifyComplete();

        verify(pkceVerifier).verifyS256("verifier", "challenge");
        verify(dpopValidationService, never()).validate(anyString(), anyString(), anyString());
    }

    @Test
    void exchangeToken_authCode_shouldReturnDpopTokenWhenDpopRequired() {
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .codeChallenge("challenge")
                .codeChallengeMethod("S256")
                .issuerState("issuer-state-2")
                .build();

        var authCodeProps = new Oid4vciProfileProperties.AuthorizationCodeProperties(
                true, true, List.of("S256"),
                true, List.of("ES256"),
                "attest_jwt_client_auth", true
        );

        when(authorizationCodeCacheStore.get("auth-code-456")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("auth-code-456")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(authCodeProps);
        doNothing().when(pkceVerifier).verifyS256("verifier", "challenge");
        when(dpopValidationService.validate("dpop-proof", "POST", TOKEN_ENDPOINT_URI))
                .thenReturn("dpop-jkt-thumbprint");
        when(issuerStateCacheStore.get("issuer-state-2")).thenReturn(Mono.just("issuance-id-2"));
        when(jwtService.issueJWT(anyString())).thenReturn("signed-dpop-jwt");

        TokenRequest request = authCodeRequest("auth-code-456", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, "dpop-proof", NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .assertNext(response -> {
                    assertEquals("signed-dpop-jwt", response.accessToken());
                    assertEquals("DPoP", response.tokenType());
                    assertTrue(response.expiresIn() > 0);
                })
                .verifyComplete();
    }

    @Test
    void exchangeToken_authCode_shouldFailOnInvalidCode() {
        when(profileProperties.authorizationCode()).thenReturn(noClientAuthProfile());
        when(authorizationCodeCacheStore.get("invalid-code"))
                .thenReturn(Mono.empty());

        TokenRequest request = authCodeRequest("invalid-code", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorMatches(e -> e instanceof OAuthTokenException ex
                        && "invalid_grant".equals(ex.getErrorCode())
                        && e.getMessage().contains("Invalid or expired authorization code"))
                .verify();
    }

    @Test
    void exchangeToken_authCode_shouldFailOnRedirectUriMismatch() {
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .build();

        when(profileProperties.authorizationCode()).thenReturn(noClientAuthProfile());
        when(authorizationCodeCacheStore.get("code-789")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("code-789")).thenReturn(Mono.empty());

        TokenRequest request = authCodeRequest("code-789", "https://evil.example.com/callback", null);

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorMatches(e -> e instanceof OAuthTokenException ex
                        && "invalid_grant".equals(ex.getErrorCode())
                        && e.getMessage().contains("redirect_uri mismatch"))
                .verify();
    }

    @Test
    void exchangeToken_authCode_shouldFailOnPkceVerificationFailure() {
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .codeChallenge("challenge")
                .codeChallengeMethod("S256")
                .build();

        var authCodeProps = new Oid4vciProfileProperties.AuthorizationCodeProperties(
                false, true, List.of("S256"),
                false, List.of("ES256"),
                "none", false
        );

        when(authorizationCodeCacheStore.get("code-pkce-fail")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("code-pkce-fail")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(authCodeProps);
        doThrow(new IllegalArgumentException("PKCE verification failed"))
                .when(pkceVerifier).verifyS256("wrong-verifier", "challenge");

        TokenRequest request = authCodeRequest("code-pkce-fail", "https://wallet/callback", "wrong-verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorMatches(e -> e instanceof OAuthTokenException oAuthTokenException
                        && "invalid_grant".equals(oAuthTokenException.getErrorCode())
                        && e.getMessage().contains("PKCE verification failed"))
                .verify();
    }

    @Test
    void exchangeToken_authCode_shouldFailOnMissingCodeVerifierWithInvalidGrant() {
        // Regression test: RFC 7636 section 4.6 mandates invalid_grant specifically for a
        // missing or mismatched code_verifier - a prior fix had collapsed this into the same
        // invalid_request mapping used for DPoP failures, which is correct for DPoP but wrong
        // for PKCE. Caught by the OIDF conformance suite's
        // fapi2-security-profile-final-ensure-pkce-code-verifier-required test.
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .codeChallenge("challenge")
                .codeChallengeMethod("S256")
                .build();

        var authCodeProps = new Oid4vciProfileProperties.AuthorizationCodeProperties(
                false, true, List.of("S256"),
                false, List.of("ES256"),
                "none", false
        );

        when(authorizationCodeCacheStore.get("code-no-verifier")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("code-no-verifier")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(authCodeProps);
        doThrow(new IllegalArgumentException("Missing code_verifier"))
                .when(pkceVerifier).verifyS256(null, "challenge");

        TokenRequest request = authCodeRequest("code-no-verifier", "https://wallet/callback", null);

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorMatches(e -> e instanceof OAuthTokenException oAuthTokenException
                        && "invalid_grant".equals(oAuthTokenException.getErrorCode())
                        && e.getMessage().equals("Missing code_verifier"))
                .verify();
    }

    @Test
    void exchangeToken_authCode_shouldFailOnMissingDpopProofWhenRequired() {
        // Regression test: DpopValidationService raises plain IllegalArgumentException, which
        // used to leak through as our internal Problem-Details error body instead of the
        // error/error_description shape RFC 6749 section 5.2 requires for /oauth/token.
        // Caught by the OIDF conformance suite's
        // fapi2-security-profile-final-ensure-holder-of-key-required test.
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .issuerState("issuer-state-dpop-fail")
                .build();

        var authCodeProps = new Oid4vciProfileProperties.AuthorizationCodeProperties(
                true, false, List.of("S256"),
                true, List.of("ES256"),
                "none", false
        );

        when(authorizationCodeCacheStore.get("code-dpop-fail")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("code-dpop-fail")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(authCodeProps);
        when(dpopValidationService.validate(null, "POST", TOKEN_ENDPOINT_URI))
                .thenThrow(new IllegalArgumentException("Missing DPoP proof"));

        TokenRequest request = authCodeRequest("code-dpop-fail", "https://wallet/callback", null);

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorMatches(e -> e instanceof OAuthTokenException oAuthTokenException
                        && "invalid_request".equals(oAuthTokenException.getErrorCode())
                        && e.getMessage().equals("Missing DPoP proof"))
                .verify();

        verify(issuerStateCacheStore, never()).get(anyString());
    }

    @Test
    void exchangeToken_authCode_shouldFailOnMissingIssuerStateInsteadOfCrashing() {
        // Regression test: issuer_state is OPTIONAL at the PAR/authorize level (a
        // wallet-initiated authorization request never sends one), but this Issuer can only
        // resolve the issuanceId an access token is bound to through it. A code without one
        // used to reach Guava's Cache.getIfPresent with a null key, which throws NPE and
        // surfaced as a raw 500 instead of a proper OAuth2 error. Caught by the OIDF
        // conformance suite's fapi2-security-profile-final-happy-flow test.
        AuthorizationCodeData codeData = AuthorizationCodeData.builder()
                .clientId("client")
                .redirectUri("https://wallet/callback")
                .issuerState(null)
                .build();

        var authCodeProps = new Oid4vciProfileProperties.AuthorizationCodeProperties(
                true, false, List.of("S256"),
                false, List.of("ES256"),
                "none", false
        );

        when(authorizationCodeCacheStore.get("code-no-issuer-state")).thenReturn(Mono.just(codeData));
        when(authorizationCodeCacheStore.delete("code-no-issuer-state")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(authCodeProps);

        TokenRequest request = authCodeRequest("code-no-issuer-state", "https://wallet/callback", null);

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorMatches(e -> e instanceof OAuthTokenException ex
                        && "invalid_grant".equals(ex.getErrorCode())
                        && e.getMessage().contains("issuer_state"))
                .verify();

        verify(issuerStateCacheStore, never()).get(anyString());
    }

    /**
     * EUD-295 AC-05: renewing an offer deletes the previous issuer_state from the store, so a code
     * obtained with it -- before or after the renewal -- no longer yields a token.
     */
    @Test
    void exchangeToken_authCode_issuerStateNoLongerInTheStore_returnsInvalidGrant() {
        when(authorizationCodeCacheStore.get("code-of-a-retired-offer")).thenReturn(Mono.just(codeIssuedTo("client")));
        when(authorizationCodeCacheStore.delete("code-of-a-retired-offer")).thenReturn(Mono.empty());
        when(profileProperties.authorizationCode()).thenReturn(noClientAuthProfile());
        doNothing().when(pkceVerifier).verifyS256("verifier", "challenge");
        when(issuerStateCacheStore.get("issuer-state-1")).thenReturn(Mono.empty());

        TokenRequest request = authCodeRequest("code-of-a-retired-offer", "https://wallet/callback", "verifier");

        StepVerifier.create(tokenService.exchangeToken(request, null, NO_CLIENT_ATTESTATION, TOKEN_ENDPOINT_URI, "https://issuer"))
                .expectErrorSatisfies(error -> {
                    OAuthTokenException ex = assertInstanceOf(OAuthTokenException.class, error);
                    assertEquals("invalid_grant", ex.getErrorCode());
                    assertEquals("Invalid or expired issuer_state", ex.getMessage());
                })
                .verify();

        verify(jwtService, never()).issueJWT(anyString());
    }
}
