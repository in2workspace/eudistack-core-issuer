package es.in2.issuer.backend.shared.infrastructure.repository;

import es.in2.issuer.backend.shared.domain.model.entities.TenantRegistry;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import reactor.core.publisher.Flux;

/**
 * The platform registry in {@code public}: read by the pool user, outside the transaction of the tenant, whose role
 * has no privileges on it (EUD-380). A call inside a tenant transaction suspends it.
 */
@Repository
@Transactional(propagation = Propagation.NOT_SUPPORTED)
public interface TenantRegistryRepository extends ReactiveCrudRepository<TenantRegistry, String> {

    Flux<TenantRegistry> findAllByStatus(String status);

}
