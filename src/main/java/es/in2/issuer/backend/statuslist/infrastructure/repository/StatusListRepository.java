package es.in2.issuer.backend.statuslist.infrastructure.repository;

import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.transaction.annotation.Transactional;
import reactor.core.publisher.Mono;

import java.time.Instant;

/**
 * Spring Data R2DBC repository for table: status_list
 */
@Transactional
public interface StatusListRepository extends ReactiveCrudRepository<StatusList, Long> {

    @Query("""
           SELECT *
           FROM status_list
           WHERE purpose = :purpose
           ORDER BY id DESC
           LIMIT 1
           """)
    Mono<StatusList> findLatestByPurpose(String purpose);

    @Query("""
           SELECT *
           FROM status_list
           WHERE purpose = :purpose AND format = :format
           ORDER BY id DESC
           LIMIT 1
           """)
    Mono<StatusList> findLatestByPurposeAndFormat(String purpose, String format);

    // @Modifying is what makes this return the affected rows. Without it the update ran as a query
    // with no result: the Mono completed empty, so a lost race was never detected (EUD-271).
    @Modifying
    @Query("""
       UPDATE status_list
       SET encoded_list = :encodedList,
           signed_credential = :signedCredential,
           updated_at = NOW()
       WHERE id = :id
         AND updated_at = :expectedUpdatedAt
       """)
    Mono<Integer> updateSignedAndEncodedIfUnchanged(
            Long id,
            String encodedList,
            String signedCredential,
            Instant expectedUpdatedAt
    );

    @Modifying
    @Query("""
       UPDATE status_list
       SET signed_credential = :signedCredential,
           updated_at = NOW()
       WHERE id = :id
       """)
    Mono<Integer> updateSignedCredential(Long id, String signedCredential);

}


