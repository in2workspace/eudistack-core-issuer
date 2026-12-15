package es.in2.issuer.backend.support;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import es.in2.issuer.backend.shared.domain.service.JWTService;
import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactoryOptions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;
import org.testcontainers.containers.PostgreSQLContainer;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static es.in2.issuer.backend.shared.domain.util.Constants.X_TENANT_HEADER;
import static es.in2.issuer.backend.support.TenantSchemaMigrations.schemaOf;

/**
 * Shared Testcontainers Postgres fixture for EUD-75 (US-02) integration
 * tests. The container and its {@code public.tenant_registry} seed (see
 * {@code db/it/tenant-registry-init.sql}) are declared as static fields on
 * this base class, so every subclass reuses the same running container and
 * (when Spring Test's context cache hits) the same {@code ApplicationContext}
 * — the standard Testcontainers "singleton container" pattern.
 *
 * <p>{@code tenant_registry} must be populated before the Spring context
 * starts because the SDK tenant schema migrator reads it from an
 * {@code ApplicationRunner} to decide which {@code <tenant>_issuer} schemas
 * to create and Flyway-migrate; {@code withInitScript} runs via JDBC right
 * after the container starts, ahead of context refresh. The script also
 * creates the platform users and tenant roles ({@link PlatformDatabaseUsers}):
 * the application connects and migrates as the platform users, while
 * {@link #databaseClient} is the container superuser, the DBA of the tests,
 * which seeds and reads any schema outside the tenancy.
 *
 * <p>Started eagerly in a static initializer (the classic Testcontainers
 * "singleton container" pattern) rather than via {@code @Testcontainers}/
 * {@code @Container} — that JUnit extension's {@code beforeAll} does not
 * reliably finish before Spring's {@code @DynamicPropertySource} suppliers
 * get evaluated during context bootstrap, which raced and failed with
 * "Mapped port can only be obtained after the container is started".
 * Class-init order has no such ambiguity: it always runs first.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
// EUD-269: the ITs send many requests of one requester within a minute, and they test other things than the
// volume limits. A subclass that tests the limits sets its own: its properties override these.
@TestPropertySource(properties = {
        "issuer.api.volume-limit.issuance.per-person=1000000",
        "issuer.api.volume-limit.issuance.systems-per-organization=1000000",
        "issuer.api.volume-limit.revocation.per-person=1000000",
        "issuer.api.volume-limit.revocation.systems-per-organization=1000000",
        "issuer.api.volume-limit.search.per-person=1000000",
        "issuer.api.volume-limit.search.systems-per-organization=1000000",
        "issuer.api.volume-limit.read.per-person=1000000",
        "issuer.api.volume-limit.read.systems-per-organization=1000000"
})
public abstract class PostgresIntegrationBase {

    /**
     * Every distinct Spring context cached by the test run keeps its own connection pool open on this
     * container, so the default {@code max_connections} (100) is exhausted once enough ITs declare their
     * own properties or mocks ("too many clients already"). {@code fsync=off} is the container's default.
     */
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withCommand("postgres", "-c", "fsync=off", "-c", "max_connections=500")
            .withInitScripts("db/it/tenant-registry-init.sql", PlatformDatabaseUsers.INIT_SCRIPT);

    static {
        POSTGRES.start();
    }

    /** The DBA of the tests: seeds and reads any schema, never through the tenancy of the application. */
    protected static final DatabaseClient databaseClient = DatabaseClient.create(ConnectionFactories.get(
            ConnectionFactoryOptions.parse(postgresR2dbcUrl()).mutate()
                    .option(ConnectionFactoryOptions.USER, POSTGRES.getUsername())
                    .option(ConnectionFactoryOptions.PASSWORD, POSTGRES.getPassword())
                    .build()));

    @DynamicPropertySource
    static void registerPostgresProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.r2dbc.url", PostgresIntegrationBase::postgresR2dbcUrl);
        registry.add("spring.flyway.url", POSTGRES::getJdbcUrl);
        PlatformDatabaseUsers.registerCredentials(registry);
    }

    /** The shared database, for an IT that starts a second application on it (another issuer instance). */
    protected static String postgresR2dbcUrl() {
        return "r2dbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort() + "/"
                + POSTGRES.getDatabaseName();
    }

    /** {@code arguments} plus those that point another application at the shared database, as the platform users. */
    protected static String[] withDatabaseArguments(String... arguments) {
        return Stream.concat(Stream.of(arguments), Stream.of(
                "--spring.r2dbc.url=" + postgresR2dbcUrl(),
                "--spring.r2dbc.username=" + PlatformDatabaseUsers.APP_USER,
                "--spring.r2dbc.password=" + PlatformDatabaseUsers.APP_PASSWORD,
                "--spring.flyway.url=" + POSTGRES.getJdbcUrl(),
                "--spring.flyway.user=" + PlatformDatabaseUsers.FLYWAY_USER,
                "--spring.flyway.password=" + PlatformDatabaseUsers.FLYWAY_PASSWORD)).toArray(String[]::new);
    }

    static String postgresUsername() {
        return POSTGRES.getUsername();
    }

    static String postgresPassword() {
        return POSTGRES.getPassword();
    }

    @LocalServerPort
    protected int port;

    @Autowired
    protected PasswordEncoder apiClientPasswordEncoder;

    @Autowired
    protected JWTService jwtService;

    @Autowired
    protected ObjectMapper objectMapper;

    protected WebTestClient webTestClient() {
        return WebTestClient.bindToServer()
                .baseUrl("http://localhost:" + port + "/issuer")
                .responseTimeout(Duration.ofSeconds(10))
                .build();
    }

    /** Inserts a row directly into {@code <tenant>_issuer.api_client}, schema-qualified so it works
     *  regardless of the caller's R2DBC search_path. */
    protected Mono<Void> seedApiClient(String tenant, String clientId, String rawSecret,
                                        boolean canTriggerIssuance, String authorizationStatus) {
        String secretHash = apiClientPasswordEncoder.encode(rawSecret);
        String schema = schemaOf(tenant);
        return databaseClient.sql("INSERT INTO \"" + schema + "\".api_client "
                        + "(client_id, authorization_status, can_trigger_issuance, secret_hash) "
                        + "VALUES (:clientId, :status, :canTriggerIssuance, :secretHash)")
                .bind("clientId", clientId)
                .bind("status", authorizationStatus)
                .bind("canTriggerIssuance", canTriggerIssuance)
                .bind("secretHash", secretHash)
                .then();
    }

    protected WebTestClient.ResponseSpec requestToken(String tenant, String clientId, String clientSecret) {
        return webTestClient()
                .post().uri("/oauth/token")
                .header(X_TENANT_HEADER, tenant)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("grant_type", "client_credentials")
                        .with("client_id", clientId)
                        .with("client_secret", clientSecret))
                .exchange();
    }

    /**
     * Mints a real, ES256-signed user access token (TD-3 / TDG-24): signed through
     * {@link JWTService#issueJWT} using the exact same {@code CryptoComponent.getECKey()}
     * bean {@code CustomAuthenticationManager} verifies against, with {@code iss} set to
     * this test server's own public issuer base URL -- a token minted this way is
     * genuinely accepted by the running application's real authentication filter, not a
     * hand-crafted unsigned token injected past it. Lets an IT drive the actual
     * HTTP -> authentication -> authorization -> DB path for a real user role
     * (TENANT_ADMIN / LEAR), which no fixture in this base class could do before --
     * {@link #requestToken} only covers the M2M {@code client_credentials} grant.
     *
     * <p>Role resolution is driven entirely by the {@code powers} here (EUD-253, the action
     * matrix's recognition): {@code domain · <tenant> · Onboarding · Execute} resolves to
     * {@code LEAR}, {@code organization · <tenant> · Onboarding · Execute} to
     * {@code TENANT_ADMIN}, and none of them to {@code USER}.
     */
    protected String mintUserAccessToken(String tenantClaim, String organizationIdentifier,
                                         List<Map<String, Object>> powers) {
        return mintUserAccessToken(tenantClaim, organizationIdentifier, powers, null);
    }

    /**
     * {@link #mintUserAccessToken(String, String, List)} for a named person: {@code mandateeEmail} goes where
     * {@code JWTService#resolvePrincipal} reads it ({@code vc.credentialSubject.mandate.mandatee.email}), so it
     * becomes the {@code Authentication} name. Without it the principal is {@code anonymous}.
     */
    protected String mintUserAccessToken(String tenantClaim, String organizationIdentifier,
                                         List<Map<String, Object>> powers, String mandateeEmail) {
        long now = Instant.now().getEpochSecond();
        ObjectNode payload = objectMapper.createObjectNode();
        payload.put("iss", "http://localhost:" + port + "/issuer");
        payload.put("sub", "it-user-" + organizationIdentifier);
        payload.put("iat", now);
        payload.put("exp", now + 3600);
        ObjectNode mandator = payload.putObject("mandator");
        mandator.put("organizationIdentifier", organizationIdentifier);
        payload.set("power", objectMapper.valueToTree(powers));
        payload.put("tenant", tenantClaim);
        if (mandateeEmail != null) {
            payload.putObject("vc").putObject("credentialSubject").putObject("mandate")
                    .putObject("mandatee").put("email", mandateeEmail);
        }
        return jwtService.issueJWT(payload.toString());
    }

    /** {@link #mintUserAccessToken(String, String, List)} for the operator role ({@code LEAR}, the
     *  organization administrator): {@code domain · <tenant> · Onboarding · Execute}. */
    protected String mintOperatorAccessToken(String tenantClaim, String organizationIdentifier) {
        return mintUserAccessToken(tenantClaim, organizationIdentifier, List.of(Map.of(
                "type", "domain", "domain", tenantClaim, "function", "Onboarding", "action", List.of("Execute"))));
    }
}
