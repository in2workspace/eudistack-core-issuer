package es.in2.issuer.backend.shared.infrastructure.repository;

import es.in2.issuer.backend.shared.domain.model.entities.Issuance;
import es.in2.issuer.backend.shared.domain.model.enums.CredentialStatusEnum;
import es.in2.issuer.backend.shared.domain.spi.IssuancePort;
import es.in2.issuer.backend.support.PostgresIntegrationBase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.Optional;
import java.util.UUID;

import static es.in2.issuer.backend.shared.domain.util.Constants.SCHEMA_SUFFIX;
import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Real Postgres coverage of the retirement of {@code holder_cnf} (EUD-406 AC-11 and EC-01, EUD-254
 * AD-10). The issuer no longer maps the column: it writes nothing to it and reads nothing from it,
 * while the column itself stays until a later migration drops it, one version after this one, so
 * the previous issuer can still be rolled back to without losing data.
 *
 * <p>The column is read here with plain SQL, schema-qualified, because the entity no longer has a
 * field for it: that is the point of the test.
 */
class HolderCnfPersistenceIT extends PostgresIntegrationBase {

    private static final String TENANT = "e2e";
    private static final String ISSUANCE_TABLE = "\"" + TENANT + SCHEMA_SUFFIX + "\".issuance";

    private static final String LEGACY_HOLDER_CNF =
            "{\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"jIoYu_tVQYeSX_WAXLz219rFkqGV6c4FTb4_cQdOaQg\","
                    + "\"y\":\"BBkUW2sUZX2kW7keQ-qZV3PCKCLOZesPpszoNGciDL4\"}}";

    @Autowired
    private IssuancePort issuancePort;

    private Issuance insertMachine(String delivery) {
        Issuance issuance = Issuance.builder()
                .credentialFormat("jwt_vc_json")
                .credentialDataSet("{}")
                .credentialStatus(CredentialStatusEnum.DRAFT)
                .organizationIdentifier("ORG-A")
                .credentialType("learcredential.machine.w3c.3")
                .email("holder@example.com")
                .delivery(delivery)
                .build();
        return issuancePort.insert(issuance)
                .contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT))
                .block();
    }

    private Issuance reread(UUID issuanceId) {
        return issuancePort.findByIssuanceId(issuanceId)
                .contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT))
                .block();
    }

    /** The stored value, or empty when the column is NULL; a missing column fails the query. */
    private Optional<String> storedHolderCnf(UUID issuanceId) {
        return databaseClient.sql("SELECT holder_cnf FROM " + ISSUANCE_TABLE + " WHERE issuance_id = :id")
                .bind("id", issuanceId)
                .map(row -> Optional.ofNullable(row.get("holder_cnf", String.class)))
                .one()
                .block();
    }

    @Test
    void insert_leavesTheHolderCnfColumnNullAndInPlace() {
        for (String delivery : new String[]{"ui", "email", "direct"}) {
            Issuance inserted = insertMachine(delivery);

            assertThat(storedHolderCnf(inserted.getIssuanceId()))
                    .as("holder_cnf of a %s issuance", delivery)
                    .isEmpty();
        }
    }

    @Test
    void aRowWithAHolderCnfFromBeforeTheDeploy_isReadAndSavedWithoutIt() {
        Issuance inserted = insertMachine("ui");
        databaseClient.sql("UPDATE " + ISSUANCE_TABLE + " SET holder_cnf = :cnf WHERE issuance_id = :id")
                .bind("cnf", LEGACY_HOLDER_CNF)
                .bind("id", inserted.getIssuanceId())
                .then()
                .block();

        Issuance toUpdate = reread(inserted.getIssuanceId());
        toUpdate.setCredentialStatus(CredentialStatusEnum.ISSUED);
        issuancePort.save(toUpdate)
                .contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT))
                .block();

        assertThat(reread(inserted.getIssuanceId()).getCredentialStatus()).isEqualTo(CredentialStatusEnum.ISSUED);
        // Not mapped, so neither read nor rewritten: the old value waits for the column to be dropped.
        assertThat(storedHolderCnf(inserted.getIssuanceId())).contains(LEGACY_HOLDER_CNF);
    }
}
