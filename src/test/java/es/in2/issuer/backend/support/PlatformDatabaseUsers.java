package es.in2.issuer.backend.support;

import org.springframework.core.io.ClassPathResource;
import org.springframework.test.context.DynamicPropertyRegistry;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * The platform database users of EUD-380 in the integration tests: the application connects as {@link #APP_USER} and
 * migrates as {@link #FLYWAY_USER}; the container superuser stays the DBA that seeds and reads.
 */
public final class PlatformDatabaseUsers {

    public static final String APP_USER = "eudistack_app_user";
    public static final String APP_PASSWORD = "app";
    public static final String FLYWAY_USER = "eudistack_flyway_user";
    public static final String FLYWAY_PASSWORD = "flyway";

    /** Creates the users and a role per tenant of {@code public.tenant_registry}, which must be seeded first. */
    public static final String INIT_SCRIPT = "db/it/platform-users.sql";

    private PlatformDatabaseUsers() {
    }

    /** The application credentials: the pool and the Flyway user. The URLs stay with each test. */
    public static void registerCredentials(DynamicPropertyRegistry registry) {
        registry.add("spring.r2dbc.username", () -> APP_USER);
        registry.add("spring.r2dbc.password", () -> APP_PASSWORD);
        registry.add("spring.flyway.user", () -> FLYWAY_USER);
        registry.add("spring.flyway.password", () -> FLYWAY_PASSWORD);
    }

    /** Runs {@link #INIT_SCRIPT} on a DBA connection, for a test that seeds the registry from Java. */
    public static void create(Connection dbaConnection) throws SQLException {
        try (Statement statement = dbaConnection.createStatement()) {
            statement.execute(new ClassPathResource(INIT_SCRIPT).getContentAsString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
