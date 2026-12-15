package es.in2.issuer.backend.support;

import org.flywaydb.core.Flyway;
import org.springframework.boot.autoconfigure.flyway.FlywayProperties;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Collections;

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
        String role = "role_tenant_" + tenant;
        try (Connection connection = DriverManager.getConnection(jdbcUrl,
                PostgresIntegrationBase.postgresUsername(), PostgresIntegrationBase.postgresPassword())) {
            if (!roleExists(connection, role)) {
                execute(connection, "CREATE ROLE %I NOLOGIN", role);
            }
            execute(connection, "GRANT %I TO %I WITH INHERIT FALSE, SET TRUE", role, PlatformDatabaseUsers.APP_USER);
            execute(connection, "GRANT USAGE ON SCHEMA public TO %I", role);
            execute(connection, "GRANT USAGE ON SCHEMA %I TO %I", schema, role);
            execute(connection, "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO %I", schema, role);
            execute(connection, "GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %I TO %I", schema, role);
        } catch (SQLException e) {
            throw new IllegalStateException("Could not grant schema " + schema + " to " + role, e);
        }
    }

    private static boolean roleExists(Connection connection, String role) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("SELECT 1 FROM pg_roles WHERE rolname = ?")) {
            statement.setString(1, role);
            try (ResultSet result = statement.executeQuery()) {
                return result.next();
            }
        }
    }

    /** Runs {@code template} with each {@code %I} quoted as an identifier by PostgreSQL itself. */
    private static void execute(Connection connection, String template, String... identifiers) throws SQLException {
        String markers = String.join(", ", Collections.nCopies(identifiers.length + 1, "?"));
        String sql;
        try (PreparedStatement statement = connection.prepareStatement("SELECT format(" + markers + ")")) {
            statement.setString(1, template);
            for (int i = 0; i < identifiers.length; i++) {
                statement.setString(i + 2, identifiers[i]);
            }
            try (ResultSet result = statement.executeQuery()) {
                result.next();
                sql = result.getString(1);
            }
        }
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }
}
