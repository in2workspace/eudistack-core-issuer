package es.in2.issuer.backend.shared.infrastructure.repository;

import es.in2.issuer.backend.shared.domain.service.TenantSigningConfigService;
import es.in2.issuer.backend.signing.domain.model.SigningModality;
import es.in2.issuer.backend.support.PostgresIntegrationBase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static es.in2.issuer.backend.support.TenantSchemaMigrations.SCHEMA_SUFFIX;
import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The active signing configuration is read from a real Postgres with the V18
 * schema (modality and status filter).
 */
class TenantSigningConfigPersistenceIT extends PostgresIntegrationBase {

    private static final String TENANT = "e2e";
    private static final String TABLE = "\"" + TENANT + SCHEMA_SUFFIX + "\".tenant_signing_config";

    @Autowired
    private TenantSigningConfigRepository repository;

    @Autowired
    private TenantSigningConfigService service;

    @BeforeEach
    @AfterEach
    void cleanTable() {
        exec("DELETE FROM " + TABLE);
    }

    private void exec(String sql) {
        databaseClient.sql(sql).then().block();
    }

    private void insertWithdrawnQtsp() {
        exec("INSERT INTO " + TABLE + " (provider, csc_api_version, provider_specific_config, status, created_at) "
                + "VALUES ('old', 'v2', '{\"url\":\"https://old.test\"}'::jsonb, 'withdrawn', now() + interval '1 hour')");
    }

    private void insertActiveOwnKey() {
        exec("INSERT INTO " + TABLE + " (provider, modality, status) VALUES ('aws-kms', 'own_key', 'active')");
    }

    private void insertActiveQtsp() {
        exec("INSERT INTO " + TABLE + " (provider, csc_api_version, provider_specific_config) "
                + "VALUES ('digitel', 'v2', '{\"url\":\"https://qtsp.test\",\"credentialId\":\"cred-1\"}'::jsonb)");
    }

    @Test
    void findActive_ignoresWithdrawnRowsEvenIfNewer() {
        insertWithdrawnQtsp();
        insertActiveOwnKey();

        var row = repository.findFirstByStatusOrderByCreatedAtDesc("active")
                .contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT))
                .block();

        assertThat(row).isNotNull();
        assertThat(row.modality()).isEqualTo("own_key");
        assertThat(row.status()).isEqualTo("active");
    }

    @Test
    void findActive_withOnlyWithdrawnRows_isEmpty() {
        insertWithdrawnQtsp();

        var row = repository.findFirstByStatusOrderByCreatedAtDesc("active")
                .contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT))
                .block();

        assertThat(row).isNull();
    }

    @Test
    void getActiveSigningConfig_qtspRow_roundTripsTheProviderConfig() {
        insertWithdrawnQtsp();
        insertActiveQtsp();

        var config = service.getActiveSigningConfig()
                .contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT))
                .block();

        assertThat(config).isNotNull();
        assertThat(config.modality()).isEqualTo(SigningModality.QTSP);
        assertThat(config.qtsp().credentialId()).isEqualTo("cred-1");
    }
}
