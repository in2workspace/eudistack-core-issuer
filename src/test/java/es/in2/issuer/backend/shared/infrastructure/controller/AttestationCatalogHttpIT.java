package es.in2.issuer.backend.shared.infrastructure.controller;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import es.in2.issuer.backend.support.ContractSchemas;
import es.in2.issuer.backend.support.PostgresIntegrationBase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static es.in2.issuer.backend.shared.domain.util.Constants.SCHEMA_SUFFIX;
import static es.in2.issuer.backend.shared.domain.util.Constants.X_TENANT_HEADER;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Attestation Catalogue API over real HTTP (server under {@code /issuer}), with real ES256 tokens
 * and Postgres: authentication and the {@code SecurityConfig} patterns of {@code /{id}}, the PDP, the
 * context path in {@code Location} and {@code instance} (D11), ETag and {@code If-Match}, the contract's
 * DoctorID v1 example (AC-02) on a type file that declares its schema URI, and the audit event of every change
 * with the person of the token (AC-12). Every response is also validated against the schemas of the
 * contract ({@code CatalogEntry}, {@code Problem}), see {@link ContractSchemas}.
 *
 * <p>Uses the pre-registered {@code e2e-tenant-a}/{@code e2e-tenant-b} schemas ({@code TenantDomainWebFilter}
 * rejects an unregistered tenant), and empties the catalog of tenant A around each test.
 */
class AttestationCatalogHttpIT extends PostgresIntegrationBase {

    private static final String TENANT_A = "e2e-tenant-a";
    private static final String TENANT_B = "e2e-tenant-b";
    private static final String ADMIN_ORG_ID = "admin-org-for-catalog-it";
    private static final String ADMIN_PERSON = "alice.admin@example.org";
    private static final String OPERATOR_ORG_ID = "operator-org-for-catalog-it";

    private static final String CATALOG = "/api/v1/attestation-catalog";
    private static final String DOCTORID = "doctorid.sd.1";
    private static final String DOCTORID_URI = "https://registry.eudistack.net/schemas/doctorid/1.0.0/dc+sd-jwt";
    private static final String DOCTORID_PATH = CATALOG + "/" + DOCTORID;

    /** The body of the DoctorID example of the contract (POST /api/v1/attestation-catalog). */
    private static final String CONTRACT_EXAMPLE = """
            {
              "schema_uri": "https://registry.eudistack.net/schemas/doctorid/1.0.0/dc+sd-jwt",
              "enabled": true,
              "delivery_modes": ["email", "ui"],
              "validity": { "default_days": 36500, "requester_can_set_dates": false },
              "subject": { "fields": [["givenName"], ["familyName"]], "separator": " " },
              "search_identifiers": [ { "name": "colegiado", "field": ["personal_administrative_number"] } ]
            }""";

    /** The same configuration, as a replace body (no schema). */
    private static final String CONTRACT_CONFIGURATION = """
            {
              "enabled": true,
              "delivery_modes": ["email", "ui"],
              "validity": { "default_days": 36500, "requester_can_set_dates": false },
              "subject": { "fields": [["givenName"], ["familyName"]], "separator": " " },
              "search_identifiers": [ { "name": "colegiado", "field": ["personal_administrative_number"] } ]
            }""";

    private ListAppender<ILoggingEvent> auditAppender;

    @DynamicPropertySource
    static void useCatalogProfiles(DynamicPropertyRegistry registry) {
        registry.add("credential.profiles.path", () -> "classpath:catalog-profiles");
    }

    @BeforeEach
    void setUp() {
        emptyCatalog(TENANT_A);
        auditAppender = new ListAppender<>();
        auditAppender.start();
        ((Logger) LoggerFactory.getLogger("AUDIT")).addAppender(auditAppender);
    }

    @AfterEach
    void cleanUp() {
        emptyCatalog(TENANT_A);
        ((Logger) LoggerFactory.getLogger("AUDIT")).detachAppender(auditAppender);
        auditAppender.stop();
    }

    // ---- AC-02: the contract example ------------------------------------------------

    @Test
    void contractExample_isCreatedReadReplacedAndDisabledThroughTheEntryPaths() {
        String admin = administratorToken(TENANT_A);

        // POST: 201, Location relative to the host root with the context path, strong ETag.
        WebTestClient.ResponseSpec created = post(admin, CONTRACT_EXAMPLE);
        created.expectStatus().isCreated()
                .expectHeader().valueEquals(HttpHeaders.LOCATION, "/issuer" + DOCTORID_PATH)
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"0\"")
                .expectBody()
                .consumeWith(conformsTo("CatalogEntry"))
                .jsonPath("$.credential_configuration_id").isEqualTo(DOCTORID)
                .jsonPath("$.schema_uri").isEqualTo(DOCTORID_URI)
                .jsonPath("$.enabled").isEqualTo(true)
                .jsonPath("$.delivery_modes[0]").isEqualTo("email")
                .jsonPath("$.delivery_modes[1]").isEqualTo("ui")
                .jsonPath("$.validity.default_days").isEqualTo(36500)
                .jsonPath("$.validity.requester_can_set_dates").isEqualTo(false)
                .jsonPath("$.validity.max_days").doesNotExist()
                .jsonPath("$.subject.fields[0][0]").isEqualTo("givenName")
                .jsonPath("$.subject.fields[1][0]").isEqualTo("familyName")
                .jsonPath("$.subject.separator").isEqualTo(" ")
                .jsonPath("$.search_identifiers[0].name").isEqualTo("colegiado")
                .jsonPath("$.search_identifiers[0].field[0]").isEqualTo("personal_administrative_number")
                .jsonPath("$.created").value(IsoDateTime::assertIso8601WithOffset)
                .jsonPath("$.updated").value(IsoDateTime::assertIso8601WithOffset);

        // GET /{id}: stored and returned as given.
        get(admin, DOCTORID_PATH)
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"0\"")
                .expectBody()
                .consumeWith(conformsTo("CatalogEntry"))
                .jsonPath("$.validity.default_days").isEqualTo(36500)
                .jsonPath("$.subject.fields[1][0]").isEqualTo("familyName")
                .jsonPath("$.search_identifiers[0].field[0]").isEqualTo("personal_administrative_number");

        get(admin, CATALOG + "?enabled=true")
                .expectStatus().isOk()
                .expectBody().consumeWith(conformsToEntries(1));

        // PUT /{id} with the ETag of the entry: new configuration, new ETag.
        String replacement = CONTRACT_CONFIGURATION.replace("36500", "100");
        put(admin, DOCTORID_PATH, "\"0\"", replacement)
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"1\"")
                .expectBody()
                .consumeWith(conformsTo("CatalogEntry"))
                .jsonPath("$.validity.default_days").isEqualTo(100);

        // PATCH /{id} with the ETag that PUT returned, no GET in between.
        patch(admin, DOCTORID_PATH, "\"1\"", "{\"enabled\": false}")
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"2\"")
                .expectBody()
                .consumeWith(conformsTo("CatalogEntry"))
                .jsonPath("$.enabled").isEqualTo(false);

        // The disabled entry is listed under enabled=false and not under enabled=true.
        get(admin, CATALOG + "?enabled=false")
                .expectStatus().isOk()
                .expectBody()
                .consumeWith(conformsToEntries(1))
                .jsonPath("$.length()").isEqualTo(1).jsonPath("$[0].credential_configuration_id").isEqualTo(DOCTORID);
        get(admin, CATALOG + "?enabled=true")
                .expectStatus().isOk()
                .expectBody().json("[]", true);
    }

    @Test
    void replace_withAStaleETag_isPreconditionFailedWithTheContextPathInTheInstance() {
        String admin = administratorToken(TENANT_A);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();
        patch(admin, DOCTORID_PATH, "\"0\"", "{\"enabled\": false}").expectStatus().isOk();

        put(admin, DOCTORID_PATH, "\"0\"", CONTRACT_CONFIGURATION)
                .expectStatus().isEqualTo(412)
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("precondition_failed")
                .jsonPath("$.instance").isEqualTo("/issuer" + DOCTORID_PATH);
    }

    @Test
    void replace_withTheConfigurationItAlreadyHas_keepsItsETag() {
        String admin = administratorToken(TENANT_A);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();

        put(admin, DOCTORID_PATH, "\"0\"", CONTRACT_CONFIGURATION)
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"0\"");
        // The ETag is still the current one: a real change made with it is accepted.
        patch(admin, DOCTORID_PATH, "\"0\"", "{\"enabled\": false}")
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"1\"");
    }

    @Test
    void patch_withTheStateTheEntryAlreadyHas_keepsItsETagAndAuditsNothing() {
        String admin = administratorToken(TENANT_A);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();
        auditAppender.list.clear();

        patch(admin, DOCTORID_PATH, "\"0\"", "{\"enabled\": true}")
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"0\"");
        assertThat(catalogAuditEvents()).isEmpty();
        // The ETag is still the current one: a real change made with it is accepted.
        patch(admin, DOCTORID_PATH, "\"0\"", "{\"enabled\": false}")
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"1\"");
        patch(admin, DOCTORID_PATH, "\"1\"", "{\"enabled\": false}")
                .expectStatus().isOk()
                .expectHeader().valueEquals(HttpHeaders.ETAG, "\"1\"");
        assertThat(catalogAuditEvents()).hasSize(1);
    }

    @Test
    void replace_withoutIfMatch_isPreconditionRequiredNotBadRequest() {
        String admin = administratorToken(TENANT_A);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();

        webTestClient().put().uri(DOCTORID_PATH)
                .headers(headers(admin, TENANT_A))
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(CONTRACT_CONFIGURATION)
                .exchange()
                .expectStatus().isEqualTo(428)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("precondition_required");
    }

    /** EC-02 (ac.md): the identifier names belong to the tenant, not to an entry; two entries may share one. */
    @Test
    void create_twoEntriesWithAnIdentifierOfTheSameNameOnDifferentAttributes_storesBoth() {
        String admin = administratorToken(TENANT_A);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();

        post(admin, """
                {
                  "schema_uri": "https://registry.eudistack.net/schemas/learcredential.employee.sd.1",
                  "enabled": true,
                  "delivery_modes": ["email"],
                  "validity": { "default_days": 365, "requester_can_set_dates": false },
                  "subject": { "fields": [["mandate", "mandatee", "email"]] },
                  "search_identifiers": [ { "name": "colegiado", "field": ["mandate", "mandatee", "employeeId"] } ]
                }""").expectStatus().isCreated();

        get(admin, DOCTORID_PATH).expectStatus().isOk().expectBody()
                .jsonPath("$.search_identifiers[0].name").isEqualTo("colegiado")
                .jsonPath("$.search_identifiers[0].field[0]").isEqualTo("personal_administrative_number");
        get(admin, CATALOG + "/learcredential.employee.sd.1").expectStatus().isOk().expectBody()
                .jsonPath("$.search_identifiers[0].name").isEqualTo("colegiado")
                .jsonPath("$.search_identifiers[0].field[2]").isEqualTo("employeeId");
    }

    @Test
    void create_theSameSchemaTwice_isConflict() {
        String admin = administratorToken(TENANT_A);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();

        post(admin, CONTRACT_EXAMPLE)
                .expectStatus().isEqualTo(409)
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("catalog_entry_already_exists")
                .jsonPath("$.instance").isEqualTo("/issuer" + CATALOG);
    }

    @Test
    void get_anEntryThatDoesNotExist_isNotFound() {
        get(administratorToken(TENANT_A), CATALOG + "/nothing.sd.1")
                .expectStatus().isNotFound()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("catalog_entry_not_found")
                .jsonPath("$.instance").isEqualTo("/issuer" + CATALOG + "/nothing.sd.1");
    }

    // ---- the entry the platform seeds with only its id (D13) -------------------------

    @Test
    void seededEntryWithOnlyItsId_isFilledOnReadAndThenReplaced() {
        seedEntryWithOnlyItsId(TENANT_A, DOCTORID);
        String admin = administratorToken(TENANT_A);

        // Read: completed from the type file, with the real schema URI of the file.
        String eTag = get(admin, DOCTORID_PATH)
                .expectStatus().isOk()
                .expectBody()
                .consumeWith(conformsTo("CatalogEntry"))
                .jsonPath("$.schema_uri").isEqualTo(DOCTORID_URI)
                .jsonPath("$.enabled").isEqualTo(true)
                // EUD-406 (EUD-254 AD-9): the ceiling of a bound type is the three modes as well.
                .jsonPath("$.delivery_modes").value(org.hamcrest.Matchers.containsInAnyOrder("direct", "email", "ui"))
                .jsonPath("$.validity.default_days").isEqualTo(36500)
                .jsonPath("$.validity.requester_can_set_dates").isEqualTo(false)
                .jsonPath("$.subject.fields[0][0]").isEqualTo("givenName")
                .jsonPath("$.subject.fields[1][0]").isEqualTo("familyName")
                .jsonPath("$.search_identifiers.length()").isEqualTo(0)
                .returnResult().getResponseHeaders().getETag();
        // W3 of the EUD-323 review: completing the row on read is not a change, its ETag stays.
        assertThat(eTag).isEqualTo("\"0\"");
        get(admin, DOCTORID_PATH).expectStatus().isOk().expectHeader().valueEquals(HttpHeaders.ETAG, "\"0\"");

        // Replace with the contract's data, using the ETag read just now.
        put(admin, DOCTORID_PATH, eTag, CONTRACT_CONFIGURATION.replace("36500", "50"))
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.validity.default_days").isEqualTo(50)
                .jsonPath("$.search_identifiers[0].name").isEqualTo("colegiado");
        get(admin, DOCTORID_PATH)
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.validity.default_days").isEqualTo(50)
                .jsonPath("$.search_identifiers[0].field[0]").isEqualTo("personal_administrative_number");
    }

    // ---- the requests of the examples are themselves valid against the contract ----------

    @Test
    void contractExamples_conformToTheContractRequestSchemas() {
        ContractSchemas.assertConforms("CatalogEntryCreate", CONTRACT_EXAMPLE);
        ContractSchemas.assertConforms("CatalogEntryConfiguration", CONTRACT_CONFIGURATION);
    }

    /** Proves the validator setup enforces {@code unevaluatedProperties}: without it the checks above would be weak. */
    @Test
    void contractCreateSchema_rejectsAnUnknownTopLevelField() {
        String withUnknownField = CONTRACT_EXAMPLE.replace("\"enabled\": true,", "\"enabled\": true, \"surprise\": 1,");

        assertThat(ContractSchemas.validate("CatalogEntryCreate", withUnknownField)).isNotEmpty();
    }

    // ---- AC-12: the trail of every change -----------------------------------------------

    @Test
    void everyChange_isAuditedWithThePersonOfTheToken_andTheOrganizationInTheDetails() {
        String admin = administratorToken(TENANT_A, ADMIN_PERSON);

        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();
        put(admin, DOCTORID_PATH, "\"0\"", CONTRACT_CONFIGURATION.replace("36500", "100")).expectStatus().isOk();
        patch(admin, DOCTORID_PATH, "\"1\"", "{\"enabled\": false}").expectStatus().isOk();

        List<String> events = catalogAuditEvents();
        assertThat(events).hasSize(3).allSatisfy(event -> {
            assertThat(event).contains("outcome=success", "userId=" + ADMIN_PERSON,
                    "resourceType=attestation-catalog", "resourceId=" + TENANT_A,
                    "credential_configuration_id=" + DOCTORID, "organization=" + ADMIN_ORG_ID);
            assertThat(event).doesNotContain("userId=" + ADMIN_ORG_ID);
        });
        assertThat(events.get(0)).contains("operation=Create").doesNotContain("changes=", "version=");
        assertThat(events.get(1)).contains("operation=Update", "default_days=36500", "default_days=100")
                .doesNotContain("version=");
        assertThat(events.get(2)).contains("operation=Disable").doesNotContain("changes=", "version=");
    }

    @Test
    void aRejectedChange_isNotAudited() {
        String admin = administratorToken(TENANT_A, ADMIN_PERSON);
        post(admin, CONTRACT_EXAMPLE).expectStatus().isCreated();
        auditAppender.list.clear();

        put(admin, DOCTORID_PATH, "\"7\"", CONTRACT_CONFIGURATION).expectStatus().isEqualTo(412);

        assertThat(catalogAuditEvents()).isEmpty();
    }

    @Test
    void aWriteTheCatalogRefusesForItsConfiguration_isAuditedAsDeniedInvalidConfiguration() {
        String admin = administratorToken(TENANT_A, ADMIN_PERSON);
        String body = CONTRACT_EXAMPLE.replace(
                "{ \"name\": \"colegiado\", \"field\": [\"personal_administrative_number\"] } ]",
                "{ \"name\": \"dni\", \"field\": [\"nationalId\"] } ]");

        post(admin, body).expectStatus().isBadRequest();

        assertThat(catalogAuditEvents()).singleElement().satisfies(event -> assertThat(event).contains(
                "outcome=failure", "userId=" + ADMIN_PERSON, "reason=InvalidConfiguration", "operation=Create",
                "credential_configuration_id=" + DOCTORID, "organization=" + ADMIN_ORG_ID));
    }

    @Test
    void aWriteOfAnOperator_isAuditedAsDeniedPolicyDenied() {
        String operator = mintOperatorAccessToken(TENANT_A, OPERATOR_ORG_ID);

        put(operator, DOCTORID_PATH, "\"0\"", CONTRACT_CONFIGURATION).expectStatus().isForbidden();

        assertThat(catalogAuditEvents()).singleElement().satisfies(event -> assertThat(event).contains(
                "outcome=failure", "reason=PolicyDenied", "operation=Update",
                "credential_configuration_id=" + DOCTORID, "organization=" + OPERATOR_ORG_ID));
    }

    @Test
    void aBodyOfTheWrongShape_isNotAudited() {
        post(administratorToken(TENANT_A, ADMIN_PERSON), "{this is not json").expectStatus().isBadRequest();

        assertThat(catalogAuditEvents()).isEmpty();
    }

    // ---- AC-04: fields that are not in the schema ------------------------------------

    @ParameterizedTest
    @CsvSource({"registrationNumber", "nationalId"})
    void create_withASearchIdentifierOutsideTheSchema_isFieldNotInSchema(String field) {
        String body = CONTRACT_EXAMPLE.replace(
                "{ \"name\": \"colegiado\", \"field\": [\"personal_administrative_number\"] } ]",
                "{ \"name\": \"colegiado\", \"field\": [\"personal_administrative_number\"] },"
                        + " { \"name\": \"dni\", \"field\": [\"" + field + "\"] } ]");

        post(administratorToken(TENANT_A), body)
                .expectStatus().isBadRequest()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("field_not_in_schema")
                .jsonPath("$.detail").isEqualTo("Field [" + field + "] is not in the schema")
                .jsonPath("$.instance").isEqualTo("/issuer" + CATALOG)
                .jsonPath("$.violations[0].field").isEqualTo("search_identifiers[1].field");
    }

    // ---- authentication, the PDP and the tenant ---------------------------------------

    @Test
    void withoutAToken_everyOperationIsUnauthorizedProblem() {
        for (HttpMethod method : List.of(HttpMethod.GET, HttpMethod.PUT, HttpMethod.PATCH)) {
            webTestClient().method(method).uri(DOCTORID_PATH)
                    .header(X_TENANT_HEADER, TENANT_A)
                    .exchange()
                    .expectStatus().isUnauthorized()
                    .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                    .expectBody().consumeWith(conformsTo("Problem"));
        }
    }

    @Test
    void operator_readsTheCatalog() {
        post(administratorToken(TENANT_A), CONTRACT_EXAMPLE).expectStatus().isCreated();
        String operator = mintOperatorAccessToken(TENANT_A, OPERATOR_ORG_ID);

        get(operator, CATALOG).expectStatus().isOk().expectBody().jsonPath("$[0].credential_configuration_id").isEqualTo(DOCTORID);
        get(operator, DOCTORID_PATH).expectStatus().isOk();
    }

    /** EUD-272: the power alone makes the tenant administrator, whatever organization holds it. */
    @Test
    void anotherOrganizationWithTheTenantAdministratorPower_changesTheCatalog() {
        String administrator = mintUserAccessToken(TENANT_A, OPERATOR_ORG_ID, List.of(Map.of(
                "type", "organization", "domain", TENANT_A, "function", "Onboarding", "action", List.of("Execute"))));

        post(administrator, CONTRACT_EXAMPLE).expectStatus().isCreated();
    }

    /** EUD-253 AC-06: the domain-type power is an organization administrator's, even in the organization
     *  that used to administer the tenant, and it does not change the catalog. */
    @Test
    void organizationAdministratorOfTheFormerAdministratorOrganization_writeIsInsufficientPermission() {
        String organizationAdministrator = mintOperatorAccessToken(TENANT_A, ADMIN_ORG_ID);

        post(organizationAdministrator, CONTRACT_EXAMPLE)
                .expectStatus().isForbidden()
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("insufficient_permission");
    }

    @Test
    void operator_writeIsInsufficientPermissionEvenWithAMalformedBodyOrAnInvalidConfiguration() {
        post(administratorToken(TENANT_A), CONTRACT_EXAMPLE).expectStatus().isCreated();
        String operator = mintOperatorAccessToken(TENANT_A, OPERATOR_ORG_ID);
        EntityExchangeResult<byte[]> before = get(operator, DOCTORID_PATH).expectStatus().isOk()
                .expectBody().returnResult();

        for (String body : List.of("{this is not json", "{\"enabled\": true, \"delivery_modes\": []}")) {
            post(operator, body)
                    .expectStatus().isForbidden()
                    .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                    .expectBody()
                    .consumeWith(conformsTo("Problem"))
                    .jsonPath("$.type").isEqualTo("insufficient_permission");
            put(operator, DOCTORID_PATH, "\"0\"", body)
                    .expectStatus().isForbidden()
                    .expectBody()
                    .consumeWith(conformsTo("Problem"))
                    .jsonPath("$.type").isEqualTo("insufficient_permission");
        }
        patch(operator, DOCTORID_PATH, "\"0\"", "{\"enabled\": false}")
                .expectStatus().isForbidden()
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("insufficient_permission");

        // AC-06: the entry does not change (W7 of the EUD-323 review).
        EntityExchangeResult<byte[]> after = get(operator, DOCTORID_PATH).expectStatus().isOk()
                .expectBody().returnResult();
        assertThat(after.getResponseHeaders().getETag()).isEqualTo(before.getResponseHeaders().getETag());
        assertThat(bodyOf(after)).isEqualTo(bodyOf(before));
    }

    @Test
    void administratorWithMalformedBody_isBadRequestProblem() {
        post(administratorToken(TENANT_A), "{this is not json")
                .expectStatus().isBadRequest()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("BAD_REQUEST")
                .jsonPath("$.instance").isEqualTo("/issuer" + CATALOG);
    }

    /** The BAD_REQUEST with violations, here for a top-level attribute the contract does not define. */
    @Test
    void administratorWithAnUnknownField_isBadRequestProblemWithViolations() {
        post(administratorToken(TENANT_A), CONTRACT_EXAMPLE.replace("\"enabled\": true,", "\"enabled\": true, \"surprise\": 1,"))
                .expectStatus().isBadRequest()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("BAD_REQUEST")
                .jsonPath("$.violations[0].field").isEqualTo("surprise");
    }

    @Test
    void tokenOfAnotherTenant_isTenantMismatch() {
        String adminOfB = administratorToken(TENANT_B);

        webTestClient().get().uri(CATALOG)
                .headers(headers(adminOfB, TENANT_A))
                .exchange()
                .expectStatus().isForbidden()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody()
                .consumeWith(conformsTo("Problem"))
                .jsonPath("$.type").isEqualTo("tenant_mismatch");
    }

    // ---- helpers ----------------------------------------------------------------------

    private WebTestClient.ResponseSpec get(String token, String uri) {
        return webTestClient().get().uri(uri).headers(headers(token, TENANT_A)).exchange();
    }

    private WebTestClient.ResponseSpec post(String token, String body) {
        return webTestClient().post().uri(CATALOG)
                .headers(headers(token, TENANT_A))
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                .exchange();
    }

    private WebTestClient.ResponseSpec put(String token, String uri, String ifMatch, String body) {
        return webTestClient().put().uri(uri)
                .headers(headers(token, TENANT_A))
                .header(HttpHeaders.IF_MATCH, ifMatch)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                .exchange();
    }

    private WebTestClient.ResponseSpec patch(String token, String uri, String ifMatch, String body) {
        return webTestClient().patch().uri(uri)
                .headers(headers(token, TENANT_A))
                .header(HttpHeaders.IF_MATCH, ifMatch)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                .exchange();
    }

    private static Consumer<HttpHeaders> headers(String token, String tenant) {
        return headers -> {
            headers.setBearerAuth(token);
            headers.set(X_TENANT_HEADER, tenant);
        };
    }

    /** The tenant's administrator: {@code organization · <tenant> · Onboarding · Execute} (EUD-272). */
    private String administratorToken(String tenant) {
        return administratorToken(tenant, null);
    }

    /** The same, as a named person ({@code mandateeEmail}, which becomes the name of the authentication). */
    private String administratorToken(String tenant, String mandateeEmail) {
        return mintUserAccessToken(tenant, ADMIN_ORG_ID, List.of(Map.of(
                "type", "organization",
                "domain", tenant,
                "function", "Onboarding",
                "action", List.of("Execute"))), mandateeEmail);
    }

    /** The body is a single response conforming to the contract schema {@code schemaName}. */
    private static Consumer<EntityExchangeResult<byte[]>> conformsTo(String schemaName) {
        return result -> ContractSchemas.assertConforms(schemaName, bodyOf(result));
    }

    /** The body is a list of exactly {@code size} entries, each conforming to {@code CatalogEntry}. */
    private Consumer<EntityExchangeResult<byte[]>> conformsToEntries(int size) {
        return result -> {
            try {
                JsonNode list = objectMapper.readTree(bodyOf(result));
                assertThat(list.isArray()).isTrue();
                assertThat(list.size()).isEqualTo(size);
                list.forEach(entry -> ContractSchemas.assertConforms("CatalogEntry", entry.toString()));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        };
    }

    private static String bodyOf(EntityExchangeResult<byte[]> result) {
        assertThat(result.getResponseBody()).as("response body").isNotNull();
        return new String(result.getResponseBody(), StandardCharsets.UTF_8);
    }

    private List<String> catalogAuditEvents() {
        return auditAppender.list.stream()
                .map(ILoggingEvent::getFormattedMessage)
                .filter(message -> message.startsWith("event=CatalogEntryChanged "))
                .toList();
    }

    private void seedEntryWithOnlyItsId(String tenant, String credentialConfigurationId) {
        databaseClient.sql("INSERT INTO \"" + tenant + SCHEMA_SUFFIX + "\".tenant_credential_profile "
                        + "(credential_configuration_id, enabled) VALUES (:id, true)")
                .bind("id", credentialConfigurationId)
                .then().block();
    }

    private void emptyCatalog(String tenant) {
        databaseClient.sql("DELETE FROM \"" + tenant + SCHEMA_SUFFIX + "\".tenant_credential_profile").then().block();
    }

    private static final class IsoDateTime {
        private IsoDateTime() {
        }

        static void assertIso8601WithOffset(Object value) {
            assertThat(OffsetDateTime.parse(String.valueOf(value))).isNotNull();
        }
    }
}
