package es.in2.issuer.backend.shared.infrastructure.config;

import com.eudistack.tenancy.webflux.TenantReactiveContext;
import es.in2.issuer.backend.shared.infrastructure.repository.IssuanceR2dbcAdapter;
import es.in2.issuer.backend.shared.infrastructure.repository.TenantConfigRepository;
import es.in2.issuer.backend.shared.infrastructure.repository.TenantRegistryRepository;
import es.in2.issuer.backend.support.PostgresIntegrationBase;
import io.r2dbc.spi.R2dbcException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.UUID;

import static es.in2.issuer.backend.shared.domain.util.Constants.X_TENANT_HEADER;
import static es.in2.issuer.backend.shared.domain.util.EndpointsConstants.CREDENTIAL_ISSUER_METADATA_WELL_KNOWN_PATH;
import static es.in2.issuer.backend.shared.domain.util.EndpointsConstants.HEALTH_PATH;
import static es.in2.issuer.backend.shared.domain.util.EndpointsConstants.ISSUANCES_PATH;
import static es.in2.issuer.backend.support.TenantSchemaMigrations.schemaOf;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * EUD-383: the issuer on the platform SDK isolates tenants with PostgreSQL roles. The application connects as
 * {@code eudistack_app_user}, which reaches a tenant schema only inside a transaction that assumed
 * {@code role_tenant_<slug>}; the tenant filter of the SDK answers before the service when the tenant is missing
 * or unknown.
 */
class TenantRoleIsolationIT extends PostgresIntegrationBase {

    private static final String TENANT_A = "e2e-tenant-a";
    private static final String TENANT_B = "e2e-tenant-b";
    private static final String PERMISSION_DENIED = "42501";

    @Autowired
    private DatabaseClient applicationDatabaseClient;

    @Autowired
    private TransactionalOperator transactionalOperator;

    @Autowired
    private TenantRegistryRepository tenantRegistryRepository;

    @Autowired
    private TenantConfigRepository tenantConfigRepository;

    @Autowired
    private IssuanceR2dbcAdapter issuanceAdapter;

    private Mono<Long> countTenantConfigOf(String schemaTenant) {
        return applicationDatabaseClient.sql("SELECT count(*) AS n FROM \"" + schemaOf(schemaTenant) + "\".tenant_config")
                .map(row -> row.get("n", Long.class))
                .one();
    }

    private Mono<Long> asTenant(String tenant, Mono<Long> work) {
        return TenantReactiveContext.runWithTenant(tenant, transactionalOperator.transactional(work));
    }

    private static String tenantConfigSnapshotOf(String tenant) {
        return databaseClient.sql("SELECT string_agg(config_key || '=' || config_value, ',' ORDER BY config_key) AS s "
                        + "FROM \"" + schemaOf(tenant) + "\".tenant_config")
                .map(row -> row.get("s", String.class))
                .one()
                .block();
    }

    private static String sqlStateOf(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof R2dbcException r2dbcException) {
                return r2dbcException.getSqlState();
            }
        }
        return null;
    }

    @Nested
    @DisplayName("Database role of the tenant (AC-07, AC-08, ES-01, ES-03)")
    class DatabaseRole {

        @Test
        @DisplayName("a transaction of tenant A reads its own schema")
        void read_ownSchemaInsideTenantTransaction_succeeds() {
            // Arrange
            Mono<Long> read = asTenant(TENANT_A, countTenantConfigOf(TENANT_A));

            // Act
            Long count = read.block();

            // Assert
            assertThat(count).isPositive();
        }

        @Test
        @DisplayName("a transaction of tenant A cannot read the schema of tenant B")
        void read_otherTenantSchemaInsideTenantTransaction_isPermissionDenied() {
            // Arrange
            Mono<Long> read = asTenant(TENANT_A, countTenantConfigOf(TENANT_B));

            // Act & Assert
            StepVerifier.create(read)
                    .expectErrorSatisfies(error -> assertThat(sqlStateOf(error)).isEqualTo(PERMISSION_DENIED))
                    .verify();
        }

        @Test
        @DisplayName("a transaction of tenant A cannot change a row of tenant B")
        void update_otherTenantSchemaInsideTenantTransaction_isPermissionDeniedAndChangesNothing() {
            // Arrange
            String before = tenantConfigSnapshotOf(TENANT_B);
            Mono<Long> update = asTenant(TENANT_A, applicationDatabaseClient
                    .sql("UPDATE \"" + schemaOf(TENANT_B) + "\".tenant_config SET config_value = 'tampered'")
                    .fetch().rowsUpdated());

            // Act & Assert
            StepVerifier.create(update)
                    .expectErrorSatisfies(error -> assertThat(sqlStateOf(error)).isEqualTo(PERMISSION_DENIED))
                    .verify();
            assertThat(tenantConfigSnapshotOf(TENANT_B)).isEqualTo(before);
        }

        @Test
        @DisplayName("outside a transaction the pool user reads no business schema")
        void read_businessSchemaOutsideTransaction_isPermissionDenied() {
            // Arrange
            Mono<Long> read = TenantReactiveContext.runWithTenant(TENANT_A, countTenantConfigOf(TENANT_A));

            // Act & Assert
            StepVerifier.create(read)
                    .expectErrorSatisfies(error -> assertThat(sqlStateOf(error)).isEqualTo(PERMISSION_DENIED))
                    .verify();
        }

        @Test
        @DisplayName("a transaction of a tenant without database role fails without data")
        void read_tenantWithoutRole_failsTheTransaction() {
            // Arrange
            Mono<Long> read = asTenant("e2e-no-role", countTenantConfigOf(TENANT_A));

            // Act & Assert
            StepVerifier.create(read)
                    .expectErrorSatisfies(error -> assertThat(sqlStateOf(error)).isNotNull())
                    .verify();
        }
    }

    @Nested
    @DisplayName("Tenant filter of the SDK (EC-01, EC-03, D-15)")
    class TenantFilter {

        @Test
        @DisplayName("a business request without X-Tenant is rejected before the service")
        void request_businessPathWithoutTenant_isBadRequest() {
            // Arrange
            WebTestClient.RequestHeadersSpec<?> request = webTestClient().get().uri(ISSUANCES_PATH);

            // Act
            WebTestClient.ResponseSpec response = request.exchange();

            // Assert
            response.expectStatus().isEqualTo(HttpStatus.BAD_REQUEST);
        }

        @Test
        @DisplayName("a request of a tenant that is not active in the registry is not found")
        void request_unregisteredTenant_isNotFound() {
            // Arrange
            WebTestClient.RequestHeadersSpec<?> request = webTestClient().get().uri(ISSUANCES_PATH)
                    .header(X_TENANT_HEADER, "e2e-unknown");

            // Act
            WebTestClient.ResponseSpec response = request.exchange();

            // Assert
            response.expectStatus().isEqualTo(HttpStatus.NOT_FOUND);
        }

        @Test
        @DisplayName("the liveness probe is served without a tenant")
        void request_livenessProbeWithoutTenant_isServed() {
            // Arrange
            WebTestClient.RequestHeadersSpec<?> request = webTestClient().get().uri(HEALTH_PATH + "/liveness");

            // Act
            WebTestClient.ResponseSpec response = request.exchange();

            // Assert
            response.expectStatus().isOk();
        }

        @Test
        @DisplayName("the issuer metadata belongs to a tenant: without X-Tenant it is rejected")
        void request_wellKnownMetadataWithoutTenant_isBadRequest() {
            // Arrange
            WebTestClient.RequestHeadersSpec<?> request = webTestClient().get().uri(CREDENTIAL_ISSUER_METADATA_WELL_KNOWN_PATH);

            // Act
            WebTestClient.ResponseSpec response = request.exchange();

            // Assert
            response.expectStatus().isEqualTo(HttpStatus.BAD_REQUEST);
        }
    }

    /** A {@code @Scheduled} method that returns a publisher, and {@code retry}, subscribe the same one again. */
    @Nested
    @DisplayName("A transactional publisher can be subscribed more than once")
    class Resubscription {

        @Test
        @DisplayName("the registry repository, outside the tenant transaction")
        void findAllByStatus_subscribedTwice_completesBothTimes() {
            // Arrange
            Flux<?> activeTenants = tenantRegistryRepository.findAllByStatus("active");

            // Act
            Flux<?> twice = activeTenants.thenMany(activeTenants);

            // Assert
            StepVerifier.create(twice)
                    .expectNextCount(4)
                    .verifyComplete();
        }

        @Test
        @DisplayName("a repository of the tenant")
        void findByConfigKey_subscribedTwice_completesBothTimes() {
            // Arrange
            Mono<?> missing = tenantConfigRepository.findByConfigKey("e2e.missing");

            // Act
            Mono<?> twice = TenantReactiveContext.runWithTenant(TENANT_A, missing.then(missing));

            // Assert
            StepVerifier.create(twice)
                    .verifyComplete();
        }

        @Test
        @DisplayName("an adapter")
        void findById_subscribedTwice_completesBothTimes() {
            // Arrange
            Mono<?> missing = issuanceAdapter.findById(UUID.randomUUID());

            // Act
            Mono<?> twice = TenantReactiveContext.runWithTenant(TENANT_A, missing.then(missing));

            // Assert
            StepVerifier.create(twice)
                    .verifyComplete();
        }
    }
}
