package es.in2.issuer.backend.issuance.infrastructure.it;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import es.in2.issuer.backend.issuance.application.workflow.CredentialOfferRenewalWorkflow;
import es.in2.issuer.backend.issuance.application.workflow.impl.IssuanceWorkflowImpl;
import es.in2.issuer.backend.issuance.domain.model.dto.IssuanceRequest;
import es.in2.issuer.backend.issuance.infrastructure.config.properties.IssuanceProperties;
import es.in2.issuer.backend.issuance.infrastructure.controller.IssuanceController;
import es.in2.issuer.backend.issuance.infrastructure.controller.IssuanceExceptionHandler;
import es.in2.issuer.backend.issuance.infrastructure.controller.IssuanceHttpEnvelopeMapper;
import es.in2.issuer.backend.oidc4vci.domain.service.CredentialOfferService;
import es.in2.issuer.backend.shared.application.workflow.CredentialSignerWorkflow;
import es.in2.issuer.backend.shared.domain.policy.IssuanceAuthorization;
import es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService;
import es.in2.issuer.backend.shared.domain.service.AuditService;
import es.in2.issuer.backend.shared.domain.service.CredentialIssuedLogger;
import es.in2.issuer.backend.shared.domain.service.DeliveryEligibilityResolver;
import es.in2.issuer.backend.shared.domain.service.HolderDidFallbackAuditor;
import es.in2.issuer.backend.shared.domain.service.IssuancePayloadNormalizer;
import es.in2.issuer.backend.shared.domain.service.IssuanceQueryService;
import es.in2.issuer.backend.shared.domain.service.IssuanceService;
import es.in2.issuer.backend.shared.domain.service.SearchIdentifierIndexer;
import es.in2.issuer.backend.shared.domain.service.TenantCredentialProfileService;
import es.in2.issuer.backend.shared.domain.model.enums.DeliveryMode;
import es.in2.issuer.backend.issuance.domain.service.TenantOrganizationService;
import es.in2.issuer.backend.shared.domain.service.PayloadSchemaValidator;
import es.in2.issuer.backend.shared.domain.service.SchemaDeliveryCeiling;
import es.in2.issuer.backend.shared.domain.spi.UrlResolver;
import es.in2.issuer.backend.shared.domain.util.factory.GenericCredentialBuilder;
import es.in2.issuer.backend.shared.infrastructure.config.CredentialProfileRegistry;
import es.in2.issuer.backend.shared.infrastructure.config.IssuanceMetrics;
import es.in2.issuer.backend.shared.infrastructure.controller.error.ErrorResponseFactory;
import es.in2.issuer.backend.shared.infrastructure.audit.IssuanceCompletionRecorder;
import es.in2.issuer.backend.shared.infrastructure.service.NoOpAuditTrailAdapter;
import es.in2.issuer.backend.statuslist.application.RevocationWorkflow;
import es.in2.issuer.backend.statuslist.application.StatusListWorkflow;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.io.support.ResourcePatternResolver;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import org.springframework.web.server.WebFilter;
import reactor.core.publisher.Mono;

import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * End-to-end rejection tests for the delivery mode and the holder key of a bound type (EUD-254 design
 * 1.1, step 12 and AD-9), against the real HTTP endpoint ({@code POST /api/v1/issuances}) with the real
 * business rule chain.
 *
 * <p>Unlike {@code IssuanceControllerTest}, {@code IssuanceWorkflow} is not mocked here: the whole
 * point is exercising {@link SchemaDeliveryCeiling} and {@link CredentialProfileRegistry} for real,
 * loaded from the classpath profile fixture, exactly as {@link IssuanceWorkflowImpl} wires them in
 * production. Everything the ceiling check runs <em>before</em> -- {@link PayloadSchemaValidator},
 * {@link PowerAuthorizationService} -- and everything a rejected request must never reach -- signing, status
 * list, persistence, the Wallet offer trigger -- are mocked, because those are the actual I/O
 * boundaries {@link IssuanceWorkflowImpl} injects.
 */
class DirectDeliveryCeilingTest {

    private static final String ISSUANCES_PATH = "/api/v1/issuances";
    private static final String BEARER_TOKEN = "Bearer operator-access-token";
    private static final String TENANT = "sandbox";
    private static final String PUBLIC_ISSUER_BASE_URL = "https://issuer.example.com";

    // The one real profile fixture on the test classpath (src/test/resources/credentials/profiles):
    // learcredential.employee.w3c.4, which declares proof_types_supported and is therefore bound
    // (requiresHolderBinding() == true): "direct" passes the ceiling and needs a holder_key (AD-9).
    private static final String BOUND_CONFIG_ID = "learcredential.employee.w3c.4";

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.builder()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .build();

    private PayloadSchemaValidator payloadSchemaValidator;
    private PowerAuthorizationService powerAuthorizationService;
    private IssuanceService issuanceService;
    private SearchIdentifierIndexer searchIdentifierIndexer;
    private CredentialOfferService credentialOfferService;
    private CredentialSignerWorkflow credentialSignerWorkflow;
    private StatusListWorkflow statusListWorkflow;
    private GenericCredentialBuilder genericCredentialBuilder;
    private WebTestClient webTestClient;

    @BeforeEach
    void setUp() {
        ResourcePatternResolver resourcePatternResolver = new PathMatchingResourcePatternResolver();
        CredentialProfileRegistry credentialProfileRegistry = new CredentialProfileRegistry(
                OBJECT_MAPPER, resourcePatternResolver, "classpath:credentials/profiles");
        SchemaDeliveryCeiling schemaDeliveryCeiling = new SchemaDeliveryCeiling(credentialProfileRegistry);

        payloadSchemaValidator = mock(PayloadSchemaValidator.class);
        powerAuthorizationService = mock(PowerAuthorizationService.class);
        IssuancePayloadNormalizer issuancePayloadNormalizer = mock(IssuancePayloadNormalizer.class);
        issuanceService = mock(IssuanceService.class);
        searchIdentifierIndexer = mock(SearchIdentifierIndexer.class);
        credentialOfferService = mock(CredentialOfferService.class);
        credentialSignerWorkflow = mock(CredentialSignerWorkflow.class);
        statusListWorkflow = mock(StatusListWorkflow.class);
        genericCredentialBuilder = mock(GenericCredentialBuilder.class);
        // The tenant leaves the type unconfigured: every mode the ceiling allows, as in production.
        DeliveryEligibilityResolver deliveryEligibilityResolver = mock(DeliveryEligibilityResolver.class);
        when(deliveryEligibilityResolver.resolveEligibleModes(any()))
                .thenReturn(Mono.just(java.util.EnumSet.allOf(DeliveryMode.class)));
        AuditService auditService = mock(AuditService.class);
        CredentialIssuedLogger credentialIssuedLogger = mock(CredentialIssuedLogger.class);
        IssuanceMetrics issuanceMetrics = mock(IssuanceMetrics.class);
        IssuanceProperties issuanceProperties = new IssuanceProperties(30, "0 0 2 * * *", 60, "0 */5 * * * ?", 30);
        // Rejection happens before the direct leg ever runs (the ceiling check is upstream of
        // performIssuanceFlow), so this collaborator is never exercised by these tests.
        HolderDidFallbackAuditor holderDidFallbackAuditor = mock(HolderDidFallbackAuditor.class);
        // The type is enabled in the tenant: the rejection under test is the ceiling's, which comes after.
        TenantCredentialProfileService tenantCredentialProfileService = mock(TenantCredentialProfileService.class);
        when(tenantCredentialProfileService.isProfileAllowed(any())).thenReturn(Mono.just(true));
        // No catalog entry filled yet: the type file decides the validity, as for a row the backfill missed.
        when(tenantCredentialProfileService.findEnabledEntry(any())).thenReturn(Mono.empty());

        // The two gates the ceiling check runs after: both must clear for the request to reach
        // SchemaDeliveryCeiling at all. Real objects have nothing to say here -- they are the
        // I/O boundaries this test stubs, not the rule under test.
        when(payloadSchemaValidator.validate(any(), any())).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new IssuanceAuthorization(null, "ORG", java.util.List.of("E1"))));
        when(issuancePayloadNormalizer.normalize(any(), any())).thenAnswer(invocation -> invocation.getArgument(1));

        IssuanceWorkflowImpl issuanceWorkflow = new IssuanceWorkflowImpl(
                issuanceService,
                credentialOfferService,
                powerAuthorizationService,
                issuancePayloadNormalizer,
                payloadSchemaValidator,
                credentialProfileRegistry,
                issuanceMetrics,
                credentialIssuedLogger,
                auditService,
                genericCredentialBuilder,
                credentialSignerWorkflow,
                statusListWorkflow,
                deliveryEligibilityResolver,
                issuanceProperties,
                schemaDeliveryCeiling,
                holderDidFallbackAuditor,
                new NoOpAuditTrailAdapter(false),
                mock(IssuanceCompletionRecorder.class),
                mock(TransactionalOperator.class),
                tenantCredentialProfileService,
                mock(TenantOrganizationService.class),
                searchIdentifierIndexer
        );

        UrlResolver urlResolver = mock(UrlResolver.class);
        when(urlResolver.publicIssuerBaseUrl(any())).thenReturn(PUBLIC_ISSUER_BASE_URL);

        IssuanceController controller = new IssuanceController(
                issuanceWorkflow,
                mock(IssuanceService.class),
                mock(IssuanceQueryService.class),
                mock(PowerAuthorizationService.class),
                mock(RevocationWorkflow.class),
                urlResolver,
                new IssuanceHttpEnvelopeMapper(),
                mock(CredentialOfferRenewalWorkflow.class)
        );

        // Stands in for TenantDomainWebFilter (which resolves the tenant against tenant_registry --
        // real I/O this test has no business exercising): writes the same context key the production
        // filter writes, so IssuanceWorkflowImpl's requireResolvedTenant() guard sees a resolved tenant.
        WebFilter tenantContextFilter = (exchange, chain) ->
                chain.filter(exchange).contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT));

        webTestClient = WebTestClient.bindToController(controller)
                .controllerAdvice(new IssuanceExceptionHandler(new ErrorResponseFactory(), 5))
                .webFilter(tenantContextFilter)
                .build();
    }

    /**
     * EUD-406 AC-05 (prd AC-19): "direct" on a bound type passes the ceiling (AD-9) but needs a
     * holder_key. Without one it is a 400 {@code invalid_holder_key} that never reaches signing, status
     * list reservation, persistence or the Wallet offer trigger.
     */
    @Test
    void createIssuance_DirectDeliveryOfBoundTypeWithoutHolderKey_Returns400AndCreatesNothing()
            throws JsonProcessingException {
        IssuanceRequest request = buildIssuanceRequest(BOUND_CONFIG_ID, "direct");

        webTestClient.post()
                .uri(ISSUANCES_PATH)
                .header("Authorization", BEARER_TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(OBJECT_MAPPER.writeValueAsString(request))
                .exchange()
                .expectStatus().isBadRequest()
                .expectBody()
                .jsonPath("$.type").isEqualTo("invalid_holder_key")
                .jsonPath("$.status").isEqualTo(400);

        verifyNoInteractions(credentialSignerWorkflow);
        verifyNoInteractions(statusListWorkflow);
        verifyNoInteractions(issuanceService);
        verifyNoInteractions(searchIdentifierIndexer);
        verifyNoInteractions(credentialOfferService);
        verifyNoInteractions(genericCredentialBuilder);
    }

    /**
     * EUD-406 AC-03 (prd AC-22): with "ui" the attestation is bound to the key the wallet proves, so a
     * holder_key is a 400 {@code invalid_holder_key} that says why, and nothing is created.
     */
    @Test
    void createIssuance_UiDeliveryWithHolderKey_Returns400NamingTheModeAndCreatesNothing()
            throws JsonProcessingException {
        IssuanceRequest request = IssuanceRequest.builder()
                .credentialConfigurationId(BOUND_CONFIG_ID)
                .payload(OBJECT_MAPPER.createObjectNode().put("key", "value"))
                .delivery("ui")
                .email("test@example.com")
                .holderKey(OBJECT_MAPPER.createObjectNode()
                        .put("kty", "EC").put("crv", "P-256").put("x", "x").put("y", "y"))
                .build();

        webTestClient.post()
                .uri(ISSUANCES_PATH)
                .header("Authorization", BEARER_TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(OBJECT_MAPPER.writeValueAsString(request))
                .exchange()
                .expectStatus().isBadRequest()
                .expectBody()
                .jsonPath("$.type").isEqualTo("invalid_holder_key")
                .jsonPath("$.detail").value(org.hamcrest.Matchers.containsString("ui delivery mode"));

        verifyNoInteractions(credentialSignerWorkflow);
        verifyNoInteractions(statusListWorkflow);
        verifyNoInteractions(issuanceService);
        verifyNoInteractions(searchIdentifierIndexer);
        verifyNoInteractions(credentialOfferService);
        verifyNoInteractions(genericCredentialBuilder);
    }

    /**
     * ES-01, EUD-268: an unknown delivery mode is rejected as a 400 {@code invalid_delivery_mode} before
     * the ceiling (or any other business rule) is even evaluated. The detail is fixed: it never echoes
     * the value sent.
     */
    @Test
    void createIssuance_InvalidDeliveryMode_Returns400InvalidDeliveryMode() throws JsonProcessingException {
        IssuanceRequest request = buildIssuanceRequest(BOUND_CONFIG_ID, "carrier-pigeon");

        webTestClient.post()
                .uri(ISSUANCES_PATH)
                .header("Authorization", BEARER_TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(OBJECT_MAPPER.writeValueAsString(request))
                .exchange()
                .expectStatus().isBadRequest()
                .expectBody()
                .jsonPath("$.type").isEqualTo("invalid_delivery_mode")
                .jsonPath("$.status").isEqualTo(400)
                .jsonPath("$.detail").isEqualTo("delivery must be one of: email, ui, direct");

        verifyNoInteractions(credentialSignerWorkflow);
        verifyNoInteractions(statusListWorkflow);
        verifyNoInteractions(issuanceService);
        verifyNoInteractions(searchIdentifierIndexer);
        verifyNoInteractions(credentialOfferService);
    }

    private IssuanceRequest buildIssuanceRequest(String credentialConfigurationId, String delivery) {
        return IssuanceRequest.builder()
                .credentialConfigurationId(credentialConfigurationId)
                .payload(OBJECT_MAPPER.createObjectNode().put("key", "value"))
                .delivery(delivery)
                .email("test@example.com")
                .build();
    }
}
