package es.in2.issuer.backend.shared.infrastructure.config;

import es.in2.issuer.backend.shared.domain.service.TenantRegistryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static es.in2.issuer.backend.shared.domain.util.Constants.POWER_DOMAIN_CONTEXT_KEY;
import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;
import static es.in2.issuer.backend.shared.domain.util.Constants.X_TENANT_HEADER;
import static es.in2.issuer.backend.shared.domain.util.EndpointsConstants.ISSUANCES_PATH;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TenantDomainWebFilterTest {

    private TenantRegistryService tenantRegistryService;
    private TenantDomainWebFilter filter;

    @BeforeEach
    void setUp() {
        tenantRegistryService = mock(TenantRegistryService.class);
        // Default: no power_domain in the registry, the power domain is the tenant itself.
        when(tenantRegistryService.getPowerDomain(anyString()))
                .thenAnswer(invocation -> Mono.just(invocation.getArgument(0)));
        filter = new TenantDomainWebFilter(tenantRegistryService);
    }

    @Test
    void filter_tenantWithPowerDomain_writesTenantAndPowerDomainToContext() {
        // Given: tenant dome-dev2 whose registry entry sets power_domain DOME
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("dome-dev2")));
        when(tenantRegistryService.getPowerDomain("dome-dev2")).thenReturn(Mono.just("DOME"));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post(ISSUANCES_PATH).header(X_TENANT_HEADER, "dome-dev2").build());
        AtomicReference<String> tenant = new AtomicReference<>();
        AtomicReference<String> powerDomain = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            tenant.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            powerDomain.set(ctx.getOrDefault(POWER_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        // When
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        // Then: the data tenant stays the tenant name, the power domain is the configured one
        assertEquals("dome-dev2", tenant.get());
        assertEquals("DOME", powerDomain.get());
    }

    @Test
    void filter_tenantWithoutPowerDomain_writesTheTenantNameAsPowerDomain() {
        // Given
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post(ISSUANCES_PATH).header(X_TENANT_HEADER, "kpmg").build());
        AtomicReference<String> powerDomain = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            powerDomain.set(ctx.getOrDefault(POWER_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        // When
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        // Then
        assertEquals("kpmg", powerDomain.get());
    }

    @Test
    void filter_noTenantHeader_writesNoPowerDomain() {
        // Given
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/issuer/ping").build());
        AtomicReference<String> powerDomain = new AtomicReference<>("untouched");
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            powerDomain.set(ctx.getOrDefault(POWER_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        // When
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        // Then
        assertNull(powerDomain.get());
    }

    /** EUD-253 FR-01 / point 12: the tenant is never deduced from the address. */
    @Test
    void filter_hostWithoutHeader_isIgnored_passesThroughWithoutTenant() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("altia")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://altia.eudistack.net/issuer/ping"));
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertNull(captured.get());
        org.mockito.Mockito.verifyNoInteractions(tenantRegistryService);
    }

    @Test
    void filter_noHostSubdomain_resolvesFromHeader() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/bootstrap")
                        .header(X_TENANT_HEADER, "kpmg")
                        .build());
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("kpmg", captured.get());
    }

    @Test
    void filter_hostAndHeaderPresent_headerTakesPrecedence() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg", "altia")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://kpmg.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "altia"));
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("altia", captured.get());
    }

    @Test
    void filter_validHostAndUnknownHeader_returns404() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://kpmg.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "altia"));
        WebFilterChain chain = ex -> Mono.error(new AssertionError("chain must not be invoked"));

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals(HttpStatus.NOT_FOUND, exchange.getResponse().getStatusCode());
    }

    @Test
    void filter_validHostAndMalformedHeader_returns400() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://kpmg.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "bad tenant!"));
        WebFilterChain chain = ex -> Mono.error(new AssertionError("chain must not be invoked"));

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals(HttpStatus.BAD_REQUEST, exchange.getResponse().getStatusCode());
    }

    @Test
    void filter_noHeaderAndBlankHost_passesThroughWithoutTenant() {
        MockServerHttpRequest request = MockServerHttpRequest.method(
                org.springframework.http.HttpMethod.GET, "/actuator/health").build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);
        AtomicReference<String> captured = new AtomicReference<>("untouched");
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertNull(captured.get());
    }

    @Test
    void filter_tenantNotRegistered_returns404() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("altia")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://altia.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "unknown"));
        WebFilterChain chain = ex -> Mono.error(new AssertionError("chain must not be invoked"));

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals(HttpStatus.NOT_FOUND, exchange.getResponse().getStatusCode());
    }

    @Test
    void filter_malformedHeaderValue_returns400() {
        // No host subdomain → falls back to X-Tenant header → malformed → 400.
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/bootstrap")
                        .header(X_TENANT_HEADER, "bad tenant!")
                        .build());
        WebFilterChain chain = ex -> Mono.error(new AssertionError("chain must not be invoked"));

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals(HttpStatus.BAD_REQUEST, exchange.getResponse().getStatusCode());
    }

    @Test
    void filter_bootstrapPath_requiresTenantHeader() {
        // Bootstrap requests have no host subdomain, so the filter falls back to
        // the X-Tenant header. With a valid header, the tenant is written to context.
        MockServerHttpRequest request = MockServerHttpRequest
                .post("/api/v1/bootstrap")
                .header(X_TENANT_HEADER, "sandbox")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);
        when(tenantRegistryService.getActiveTenantSchemas())
                .thenReturn(Mono.just(java.util.List.of("sandbox", "dome", "kpmg")));
        AtomicReference<String> captured = new AtomicReference<>("untouched");
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("sandbox", captured.get());
    }

    @Test
    void filter_bootstrapPath_rejectsMalformedTenantHeader() {
        // Malformed X-Tenant header is rejected with 400 (same as any other endpoint).
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/bootstrap")
                        .header(X_TENANT_HEADER, "bad tenant!"));
        WebFilterChain chain = ex -> Mono.error(new AssertionError("chain must not be invoked"));

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals(HttpStatus.BAD_REQUEST, exchange.getResponse().getStatusCode());
    }

    @Test
    void filter_healthPath_bypassesWithoutTenantLookup() {
        // Liveness/readiness probes hit the container IP directly, so the host
        // has no tenant segment. The filter must skip tenant resolution entirely
        // to avoid noisy "Tenant not found" warnings.
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://127.0.0.1:8080/health").build());
        AtomicReference<String> captured = new AtomicReference<>("untouched");
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertNull(captured.get());
    }

    @Test
    void filter_prometheusPath_bypassesWithoutTenantLookup() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://127.0.0.1:8080/prometheus").build());
        AtomicReference<String> captured = new AtomicReference<>("untouched");
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertNull(captured.get());
    }

    @Test
    void filter_headerWithStgSuffix_stripsBeforeRegistryLookup() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("sandbox")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://sandbox-stg.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "sandbox-stg"));
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("sandbox", captured.get());
    }

    @Test
    void filter_headerWithDevSuffix_stripsBeforeRegistryLookup() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("platform")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://platform-dev.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "platform-dev"));
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("platform", captured.get());
    }

    @Test
    void filter_headerWithPreSuffix_stripsBeforeRegistryLookup() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("dome")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://dome-pre.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "dome-pre"));
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("dome", captured.get());
    }

    @Test
    void filter_tenantWithoutEnvSuffix_passesThroughUnchanged() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("https://kpmg.eudistack.net/issuer/ping")
                        .header(X_TENANT_HEADER, "kpmg"));
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("kpmg", captured.get());
    }

    @Test
    void filter_issuancesPath_isNotTenantAgnostic_resolvesTenant() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post(ISSUANCES_PATH)
                        .header(X_TENANT_HEADER, "kpmg")
                        .build());
        AtomicReference<String> captured = new AtomicReference<>();
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            captured.set(ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null));
            return Mono.empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals("kpmg", captured.get());
    }

    @Test
    void filter_issuancesPathWithoutResolvableTenant_failsClosedWith404() {
        when(tenantRegistryService.getActiveTenantSchemas()).thenReturn(Mono.just(List.of("kpmg")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post(ISSUANCES_PATH)
                        .header(X_TENANT_HEADER, "unknown-tenant")
                        .build());
        WebFilterChain chain = ex -> Mono.empty();

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertEquals(HttpStatus.NOT_FOUND, exchange.getResponse().getStatusCode());
    }
}
