package es.in2.issuer.backend.shared.infrastructure.config.security;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.Authentication;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.junit.jupiter.api.Assertions.*;

class DualTokenServerAuthenticationConverterTest {

    private final DualTokenServerAuthenticationConverter converter = new DualTokenServerAuthenticationConverter();

    @Test
    void convert_withValidBearer_returnsDualTokenAuth_carryingExchange() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/resource")
                .header(HttpHeaders.AUTHORIZATION, "Bearer access-123")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        Mono<Authentication> result = converter.convert(exchange);

        StepVerifier.create(result)
                .assertNext(auth -> {
                    DualTokenAuthentication dual = assertInstanceOf(DualTokenAuthentication.class, auth);
                    assertEquals("access-123", dual.getCredentials());
                    assertEquals("N/A", dual.getPrincipal());
                    assertFalse(dual.isAuthenticated());
                    assertSame(exchange, dual.getRequestExchange());
                })
                .verifyComplete();
    }

    @Test
    void convert_withAnIdTokenHeader_ignoresIt() {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/issuances")
                .header(HttpHeaders.AUTHORIZATION, "Bearer access-123")
                .header("X-ID-Token", "eyJhbGciOiJub25lIn0.eyJlbWFpbCI6InZpY3RpbUBleGFtcGxlLmNvbSJ9.forged")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .assertNext(auth -> assertEquals(new DualTokenAuthentication("access-123", exchange), auth))
                .verifyComplete();
    }

    @Test
    void convert_withDPoPScheme_extractsTheAccessToken() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/resource")
                .header(HttpHeaders.AUTHORIZATION, "DPoP access-456")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .assertNext(auth -> assertEquals("access-456", auth.getCredentials()))
                .verifyComplete();
    }

    @Test
    void convert_withLowercaseBearerAndExtraSpaces_trimsAndParses() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/health")
                .header(HttpHeaders.AUTHORIZATION, "bearer    abc123   ")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .assertNext(auth -> assertEquals("abc123", auth.getCredentials()))
                .verifyComplete();
    }

    @Test
    void convert_withoutAuthorizationHeader_returnsEmpty() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/no-auth").build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .verifyComplete();
    }

    @Test
    void convert_withOnlyAnIdTokenHeader_returnsEmpty() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/no-auth")
                .header("X-ID-Token", "id-456")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .verifyComplete();
    }

    @Test
    void convert_withNonBearerAuthorization_returnsEmpty() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/basic")
                .header(HttpHeaders.AUTHORIZATION, "Basic Zm9vOmJhcg==")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .verifyComplete();
    }

    @Test
    void convert_withBearerWithoutToken_allowsEmptyAccessToken() {
        MockServerHttpRequest request = MockServerHttpRequest.get("/edge")
                .header(HttpHeaders.AUTHORIZATION, "Bearer ")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        StepVerifier.create(converter.convert(exchange))
                .assertNext(auth -> assertEquals("", auth.getCredentials()))
                .verifyComplete();
    }
}
