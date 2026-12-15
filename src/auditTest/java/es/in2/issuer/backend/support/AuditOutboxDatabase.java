package es.in2.issuer.backend.support;

import org.springframework.core.io.ClassPathResource;
import org.springframework.r2dbc.connection.init.ResourceDatabasePopulator;
import org.springframework.r2dbc.core.DatabaseClient;
import reactor.core.publisher.Mono;

import java.time.Duration;

/**
 * The audit outbox of an integration test database, as a deployment has it: the table already exists, since the
 * platform users of EUD-380 cannot create in {@code public}, and they hold the privileges of the audit work order.
 * The pool user runs the dispatcher outside any tenant; the tenant roles only stage events.
 */
public final class AuditOutboxDatabase {

    private static final String STARTER_SCRIPT = "db/audit-outbox/V1__public_audit_outbox.sql";

    private AuditOutboxDatabase() {
    }

    /** Creates the table and grants it on a DBA client. Idempotent: the tests share the database. */
    public static void create(DatabaseClient dba) {
        new ResourceDatabasePopulator(new ClassPathResource(STARTER_SCRIPT))
                .populate(dba.getConnectionFactory())
                .then(grant(dba, "SELECT, INSERT, UPDATE, DELETE", PlatformDatabaseUsers.APP_USER))
                .thenMany(dba.sql("SELECT schema_name FROM public.tenant_registry")
                        .map(row -> row.get(0, String.class))
                        .all())
                .concatMap(tenant -> grant(dba, "INSERT", "\"role_tenant_" + tenant + "\""))
                .then()
                .block(Duration.ofSeconds(30));
    }

    private static Mono<Void> grant(DatabaseClient dba, String privileges, String role) {
        return dba.sql("GRANT " + privileges + " ON public.audit_outbox TO " + role).then();
    }
}
