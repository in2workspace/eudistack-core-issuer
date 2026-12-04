package es.in2.issuer.backend.shared.domain.service;

import reactor.core.publisher.Mono;

import java.util.List;

public interface TenantRegistryService {

    Mono<List<String>> getActiveTenantSchemas();

    /**
     * Returns the tenant_type for the given schema
     * ({@code simple}, {@code multi_org}, {@code platform}), or empty Mono
     * if the tenant is not found.
     */
    Mono<String> getTenantType(String schemaName);

    /**
     * Returns the human-readable display name of the tenant, or the schema name itself when the
     * tenant is unknown or has no display name.
     */
    Mono<String> getDisplayName(String schemaName);

    /**
     * Returns the domain of the powers the tenant recognizes: its {@code power_domain} when set and not
     * blank, the schema name itself otherwise (also for a tenant that is not active). Read from the same
     * cache as {@link #getActiveTenantSchemas()}, so a change in the registry is picked up within its TTL.
     */
    Mono<String> getPowerDomain(String schemaName);

}
