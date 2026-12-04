package es.in2.issuer.backend.shared.domain.service.impl;

import com.github.benmanes.caffeine.cache.AsyncCache;
import com.github.benmanes.caffeine.cache.Caffeine;
import es.in2.issuer.backend.shared.domain.model.entities.TenantRegistry;
import es.in2.issuer.backend.shared.domain.service.TenantRegistryService;
import es.in2.issuer.backend.shared.infrastructure.repository.TenantRegistryRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

@Slf4j
@Service
public class TenantRegistryServiceImpl implements TenantRegistryService {

    private static final String CACHE_KEY = "active_tenants";
    private static final Duration CACHE_TTL = Duration.ofMinutes(5);

    private final TenantRegistryRepository tenantRegistryRepository;
    // The active registry rows, from which both the active schemas and their power domains are read.
    private final AsyncCache<String, List<TenantRegistry>> cache;
    private final ConcurrentMap<String, String> tenantTypeCache = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, String> displayNameCache = new ConcurrentHashMap<>();

    public TenantRegistryServiceImpl(TenantRegistryRepository tenantRegistryRepository) {
        this.tenantRegistryRepository = tenantRegistryRepository;
        this.cache = Caffeine.newBuilder()
                .expireAfterWrite(CACHE_TTL)
                .buildAsync();
    }

    @Override
    public Mono<List<String>> getActiveTenantSchemas() {
        return activeTenants()
                .map(tenants -> tenants.stream().map(TenantRegistry::schemaName).toList());
    }

    @Override
    public Mono<String> getPowerDomain(String schemaName) {
        return activeTenants()
                .map(tenants -> tenants.stream()
                        .filter(tenant -> tenant.schemaName().equals(schemaName))
                        .map(TenantRegistry::powerDomain)
                        .filter(domain -> domain != null && !domain.isBlank())
                        .map(String::trim)
                        .findFirst()
                        .orElse(schemaName));
    }

    private Mono<List<TenantRegistry>> activeTenants() {
        CompletableFuture<List<TenantRegistry>> cached = cache.getIfPresent(CACHE_KEY);
        if (cached != null) {
            return Mono.fromFuture(cached);
        }
        return tenantRegistryRepository.findAllByStatus("active")
                .collectList()
                .doOnNext(tenants -> {
                    log.debug("Loaded {} active tenants from registry", tenants.size());
                    cache.put(CACHE_KEY, CompletableFuture.completedFuture(List.copyOf(tenants)));
                });
    }

    @Override
    public Mono<String> getTenantType(String schemaName) {
        String cached = tenantTypeCache.get(schemaName);
        if (cached != null) {
            return Mono.just(cached);
        }
        return tenantRegistryRepository.findById(schemaName)
                .map(TenantRegistry::tenantType)
                .doOnNext(type -> tenantTypeCache.put(schemaName, type));
    }

    @Override
    public Mono<String> getDisplayName(String schemaName) {
        String cached = displayNameCache.get(schemaName);
        if (cached != null) {
            return Mono.just(cached);
        }
        return tenantRegistryRepository.findById(schemaName)
                .flatMap(tenant -> Mono.justOrEmpty(tenant.displayName()))
                .filter(name -> !name.isBlank())
                .defaultIfEmpty(schemaName)
                .doOnNext(name -> displayNameCache.put(schemaName, name));
    }

}
