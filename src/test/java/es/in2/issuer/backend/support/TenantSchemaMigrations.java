package es.in2.issuer.backend.support;

import org.flywaydb.core.Flyway;
import org.springframework.boot.autoconfigure.flyway.FlywayProperties;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Drives the tenant Flyway migrations by hand for an unregistered tenant schema, so an IT can
 * stop at a given version, seed data, and migrate on -- or simply get a fully migrated schema
 * of its own that no other IT touches.
 *
 * <p>Migrates as the Flyway user, like the SDK migrator, and then does as the DBA what the tenant
 * onboarding and the SDK migrator do for a registered tenant: creates {@code role_tenant_<tenant>},
 * grants it to the pool user and grants it the DML of the schema, so the application can reach it.
 */
public final class TenantSchemaMigrations {

    public static final String SCHEMA_SUFFIX = "_issuer";

    private TenantSchemaMigrations() {
    }

    public static String schemaOf(String tenant) {
        return tenant + SCHEMA_SUFFIX;
    }

    /** Creates the schema if needed and migrates it up to {@code targetVersion} ({@code null} = latest). */
    public static void migrate(FlywayProperties flywayProperties, String tenant, String targetVersion) {
        String schema = schemaOf(tenant);
        var configuration = Flyway.configure()
                .dataSource(flywayProperties.getUrl(), flywayProperties.getUser(), flywayProperties.getPassword())
                .locations("classpath:db/tenant")
                .defaultSchema(schema)
                .schemas(schema)
                .createSchemas(true)
                .table("flyway_schema_history");
        if (targetVersion != null) {
            configuration.target(targetVersion);
        }
        configuration.load().migrate();
        grantToTenantRole(flywayProperties.getUrl(), tenant, schema);
    }

    private static void grantToTenantRole(String jdbcUrl, String tenant, String schema) {
        String roleName = "role_tenant_" + tenant;
        String role = "\"" + roleName + "\"";
        String quotedSchema = "\"" + schema + "\"";
        try (Connection connection = DriverManager.getConnection(jdbcUrl,
                PostgresIntegrationBase.postgresUsername(), PostgresIntegrationBase.postgresPassword());
             Statement statement = connection.createStatement()) {
            statement.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '" + roleName
                    + "') THEN CREATE ROLE " + role + " NOLOGIN; END IF; END $$");
            statement.execute("GRANT " + role + " TO " + PlatformDatabaseUsers.APP_USER
                    + " WITH INHERIT FALSE, SET TRUE");
            statement.execute("GRANT USAGE ON SCHEMA public TO " + role);
            statement.execute("GRANT USAGE ON SCHEMA " + quotedSchema + " TO " + role);
            statement.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + quotedSchema
                    + " TO " + role);
            statement.execute("GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA " + quotedSchema
                    + " TO " + role);
        } catch (SQLException e) {
            throw new IllegalStateException("Could not grant schema " + schema + " to " + roleName, e);
        }
    }
}
