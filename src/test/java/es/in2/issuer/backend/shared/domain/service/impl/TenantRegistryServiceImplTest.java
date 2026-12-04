package es.in2.issuer.backend.shared.domain.service.impl;

import es.in2.issuer.backend.shared.domain.model.entities.TenantRegistry;
import es.in2.issuer.backend.shared.infrastructure.repository.TenantRegistryRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TenantRegistryServiceImplTest {

    private TenantRegistryRepository repository;
    private TenantRegistryServiceImpl service;

    @BeforeEach
    void setUp() {
        repository = mock(TenantRegistryRepository.class);
        service = new TenantRegistryServiceImpl(repository);
    }

    private static TenantRegistry tenant(String schema, String displayName) {
        return new TenantRegistry(schema, displayName, "simple", "active", null, null, null);
    }

    private static TenantRegistry tenantWithPowerDomain(String schema, String powerDomain) {
        return new TenantRegistry(schema, schema, "simple", "active", null, null, powerDomain);
    }

    @Test
    void getPowerDomain_tenantWithPowerDomain_returnsIt() {
        // Given
        when(repository.findAllByStatus("active")).thenReturn(Flux.just(tenantWithPowerDomain("dome-dev2", "DOME")));

        // When / Then
        StepVerifier.create(service.getPowerDomain("dome-dev2")).expectNext("DOME").verifyComplete();
    }

    @Test
    void getPowerDomain_nullOrBlankPowerDomain_fallsBackToSchemaName() {
        // Given
        when(repository.findAllByStatus("active")).thenReturn(Flux.just(
                tenantWithPowerDomain("sandbox", null), tenantWithPowerDomain("kpmg", "  ")));

        // When / Then
        StepVerifier.create(service.getPowerDomain("sandbox")).expectNext("sandbox").verifyComplete();
        StepVerifier.create(service.getPowerDomain("kpmg")).expectNext("kpmg").verifyComplete();
    }

    @Test
    void getPowerDomain_unknownTenant_fallsBackToSchemaName() {
        // Given
        when(repository.findAllByStatus("active")).thenReturn(Flux.just(tenantWithPowerDomain("dome-dev2", "DOME")));

        // When / Then
        StepVerifier.create(service.getPowerDomain("ghost")).expectNext("ghost").verifyComplete();
    }

    @Test
    void getPowerDomain_andActiveSchemas_areServedFromTheSameCache() {
        // Given
        when(repository.findAllByStatus("active")).thenReturn(Flux.just(
                tenantWithPowerDomain("dome-dev2", "DOME"), tenantWithPowerDomain("sandbox", null)));

        // When
        StepVerifier.create(service.getActiveTenantSchemas()).expectNext(List.of("dome-dev2", "sandbox")).verifyComplete();
        StepVerifier.create(service.getPowerDomain("dome-dev2")).expectNext("DOME").verifyComplete();

        // Then
        verify(repository, times(1)).findAllByStatus("active");
    }

    @Test
    void getDisplayName_tenantWithDisplayName_returnsIt() {
        when(repository.findById("dome")).thenReturn(Mono.just(tenant("dome", "DOME Marketplace")));

        StepVerifier.create(service.getDisplayName("dome")).expectNext("DOME Marketplace").verifyComplete();
    }

    @Test
    void getDisplayName_blankDisplayName_fallsBackToSchemaName() {
        when(repository.findById("dome")).thenReturn(Mono.just(tenant("dome", " ")));

        StepVerifier.create(service.getDisplayName("dome")).expectNext("dome").verifyComplete();
    }

    @Test
    void getDisplayName_nullDisplayName_fallsBackToSchemaName() {
        when(repository.findById("dome")).thenReturn(Mono.just(tenant("dome", null)));

        StepVerifier.create(service.getDisplayName("dome")).expectNext("dome").verifyComplete();
    }

    @Test
    void getDisplayName_unknownTenant_fallsBackToSchemaName() {
        when(repository.findById("ghost")).thenReturn(Mono.empty());

        StepVerifier.create(service.getDisplayName("ghost")).expectNext("ghost").verifyComplete();
    }

    @Test
    void getDisplayName_secondCall_isServedFromCache() {
        when(repository.findById("dome")).thenReturn(Mono.just(tenant("dome", "DOME Marketplace")));

        service.getDisplayName("dome").block();
        StepVerifier.create(service.getDisplayName("dome")).expectNext("DOME Marketplace").verifyComplete();

        verify(repository, times(1)).findById("dome");
    }
}
