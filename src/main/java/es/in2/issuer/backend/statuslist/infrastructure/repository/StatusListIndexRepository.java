package es.in2.issuer.backend.statuslist.infrastructure.repository;

import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.transaction.annotation.Transactional;
import reactor.core.publisher.Mono;

import java.util.UUID;

@Transactional
public interface StatusListIndexRepository extends ReactiveCrudRepository<StatusListIndex, Long> {

    Mono<StatusListIndex> findByIssuanceId(UUID issuanceId);

    Mono<Long> countByStatusListId(Long statusListId);

    Mono<Void> deleteByIssuanceId(UUID issuanceId);
}



