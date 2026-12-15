package es.in2.issuer.backend.support;

import es.in2.issuer.backend.shared.domain.service.TenantRegistryService;
import reactor.core.publisher.Mono;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;

/** Stubs of the tenant registry shared by the tests that run the real power decision point. */
public final class TenantRegistryStubs {

    private TenantRegistryStubs() {
    }

    /**
     * Answers {@code getPowerDomain} as the registry does for a tenant without {@code power_domain}: the tenant
     * name itself. Lenient, so a test that never reaches a power decision does not fail on an unused stub.
     */
    public static TenantRegistryService powerDomainIsTenantName(TenantRegistryService registry) {
        lenient().when(registry.getPowerDomain(anyString()))
                .thenAnswer(invocation -> Mono.just(invocation.getArgument(0, String.class)));
        return registry;
    }
}
