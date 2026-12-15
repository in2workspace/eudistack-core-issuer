package es.in2.issuer.backend.issuance.application.workflow.impl;

import es.in2.issuer.backend.signing.domain.model.SigningFailureReason;
import es.in2.issuer.backend.signing.domain.exception.SigningException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.issuer.backend.oidc4vci.domain.service.CredentialOfferService;
import es.in2.issuer.backend.shared.application.workflow.CredentialSignerWorkflow;
import es.in2.issuer.backend.shared.domain.exception.LearIssuancePolicyException;
import es.in2.issuer.backend.shared.domain.exception.CredentialConfigurationNotEnabledException;
import es.in2.issuer.backend.shared.domain.exception.CredentialTypeUnsupportedException;
import es.in2.issuer.backend.shared.domain.exception.EmailCommunicationException;
import es.in2.issuer.backend.shared.domain.exception.PayloadValidationException;
import es.in2.issuer.backend.shared.domain.exception.TenantNotResolvedException;
import es.in2.issuer.backend.shared.domain.exception.DeliveryModeNotEligibleException;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEventType;
import es.in2.issuer.backend.shared.domain.model.audit.AuditResult;
import es.in2.issuer.backend.shared.domain.service.SchemaDeliveryCeiling;
import es.in2.issuer.backend.issuance.domain.exception.DeliveryFailedException;
import es.in2.issuer.backend.shared.domain.spi.RecordingAuditTrail;
import es.in2.issuer.backend.shared.infrastructure.audit.IssuanceCompletionRecorder;
import es.in2.issuer.backend.issuance.domain.exception.InvalidDeliveryModeException;
import es.in2.issuer.backend.issuance.domain.exception.UnknownOrganizationException;
import es.in2.issuer.backend.issuance.domain.service.TenantOrganizationService;
import es.in2.issuer.backend.issuance.domain.model.DeliveryErrorCode;
import es.in2.issuer.backend.issuance.domain.exception.InvalidGrantTypeException;
import es.in2.issuer.backend.issuance.domain.exception.InvalidHolderKeyException;
import es.in2.issuer.backend.issuance.domain.model.DeliveryResult;
import es.in2.issuer.backend.issuance.domain.model.DeliveryTrace;
import es.in2.issuer.backend.issuance.domain.model.dto.IssuanceRequest;
import es.in2.issuer.backend.issuance.domain.model.dto.IssuanceResponse;
import es.in2.issuer.backend.issuance.infrastructure.config.properties.IssuanceProperties;
import es.in2.issuer.backend.shared.domain.service.DeliveryEligibilityResolver;
import es.in2.issuer.backend.shared.domain.model.catalog.CatalogEntry;
import es.in2.issuer.backend.shared.domain.model.dto.*;
import es.in2.issuer.backend.shared.domain.model.dto.credential.profile.CredentialProfile;
import es.in2.issuer.backend.shared.domain.model.entities.Issuance;
import es.in2.issuer.backend.shared.domain.model.enums.CredentialStatusEnum;
import es.in2.issuer.backend.shared.domain.policy.IssuanceAuthorization;
import es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService;
import es.in2.issuer.backend.shared.domain.service.AuditService;
import es.in2.issuer.backend.shared.domain.service.CredentialIssuedLogger;
import es.in2.issuer.backend.shared.domain.service.HolderDidFallbackAuditor;
import es.in2.issuer.backend.shared.domain.service.IssuanceService;
import es.in2.issuer.backend.shared.domain.service.SearchIdentifierIndexer;
import es.in2.issuer.backend.shared.domain.service.IssuancePayloadNormalizer;
import es.in2.issuer.backend.shared.domain.service.PayloadSchemaValidator;
import es.in2.issuer.backend.shared.domain.service.TenantCredentialProfileService;
import es.in2.issuer.backend.shared.domain.util.factory.GenericCredentialBuilder;
import es.in2.issuer.backend.shared.infrastructure.config.CredentialProfileRegistry;
import es.in2.issuer.backend.shared.infrastructure.config.IssuanceMetrics;
import es.in2.issuer.backend.statuslist.application.StatusListWorkflow;
import es.in2.issuer.backend.statuslist.domain.model.StatusListEntry;
import es.in2.issuer.backend.statuslist.domain.model.StatusListFormat;
import es.in2.issuer.backend.statuslist.domain.model.StatusPurpose;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import es.in2.issuer.backend.signing.domain.exception.SigningConfigurationChangedException;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import es.in2.issuer.backend.shared.domain.model.enums.DeliveryMode;
import java.util.EnumSet;
import java.util.UUID;
import java.util.concurrent.TimeoutException;

import static es.in2.issuer.backend.shared.domain.util.Constants.AUTHORIZATION_CODE;
import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class IssuanceWorkflowImplTest {

    private static final String BASE_URL = "https://test.example/issuer";
    private static final String CONFIG_ID = "learcredential.employee.w3c.4";
    /** One of the two types exempted from ADR-110 by AD-8: cnf sourced from the request holder_key. */
    private static final String EXEMPT_CONFIG_ID = "learcredential.machine.w3c.3";
    private static final String BEARER_TOKEN = "Bearer operator-access-token";
    private static final String EMAIL = "test@example.com";
    private static final String TENANT_ID = "sandbox";
    private static final int HYBRID_WALLET_TIMEOUT_SECONDS = 1;

    /**
     * Every call below simulates a request that already went through {@code TenantDomainWebFilter}
     * with a resolved tenant (EUD-170: {@code issueCredential} now fails closed without one).
     * Tenant-specific behavior itself (fail-closed, attribution) is covered separately below.
     */
    private static <T> Mono<T> withTenant(Mono<T> mono) {
        return mono.contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, TENANT_ID));
    }

    @Mock private IssuanceService issuanceService;
    @Mock private CredentialOfferService credentialOfferService;
    @Mock private PowerAuthorizationService powerAuthorizationService;
    @Mock private IssuancePayloadNormalizer issuancePayloadNormalizer;

    private static final IssuanceAuthorization ISSUANCE_AUTHORIZATION =
            new IssuanceAuthorization(null, "ORGID", List.of("E1"));
    @Mock private PayloadSchemaValidator payloadSchemaValidator;
    @Mock private CredentialProfileRegistry credentialProfileRegistry;
    @Mock private IssuanceMetrics issuanceMetrics;
    @Mock private CredentialIssuedLogger credentialIssuedLogger;
    @Mock private AuditService auditService;
    @Mock private GenericCredentialBuilder genericCredentialBuilder;
    @Mock private CredentialSignerWorkflow credentialSignerWorkflow;
    @Mock private StatusListWorkflow statusListWorkflow;
    @Mock private DeliveryEligibilityResolver deliveryEligibilityResolver;
    @Mock private SchemaDeliveryCeiling schemaDeliveryCeiling;
    @Mock private HolderDidFallbackAuditor holderDidFallbackAuditor;
    @Mock private TransactionalOperator transactionalOperator;
    @Mock private IssuanceCompletionRecorder issuanceCompletionRecorder;

    @Spy private RecordingAuditTrail auditTrail = new RecordingAuditTrail();
    @Mock private TenantCredentialProfileService tenantCredentialProfileService;
    @Mock private TenantOrganizationService tenantOrganizationService;
    @Mock private SearchIdentifierIndexer searchIdentifierIndexer;

    @Spy
    private IssuanceProperties issuanceProperties =
            new IssuanceProperties(30, "0 0 2 * * *", 60, "0 */5 * * * ?", HYBRID_WALLET_TIMEOUT_SECONDS);

    @InjectMocks
    private IssuanceWorkflowImpl workflow;

    @BeforeEach
    void setUpDeliveryEligibility() {
        // No catalog entry by default: the builder falls back to the type file (D9).
        lenient().when(tenantCredentialProfileService.findEnabledEntry(anyString())).thenReturn(Mono.empty());
        // Every type enabled in the tenant by default; the tests of a type that is not override it.
        lenient().when(tenantCredentialProfileService.isProfileAllowed(anyString())).thenReturn(Mono.just(true));
        // An organization indicated with E2 is of the tenant by default; the tests of one that is not override it.
        lenient().when(tenantOrganizationService.requireOrganizationOfTenant(anyString())).thenReturn(Mono.empty());
        // Withdrawing the draft of a failed offer succeeds by default (EUD-254 design AD-4).
        lenient().when(issuanceService.withdrawIssuance(anyString())).thenReturn(Mono.empty());
        // Identity by default: the normalizer has its own tests; here only the tests about what the
        // workflow does with its result override it.
        lenient().when(issuancePayloadNormalizer.normalize(anyString(), any()))
                .thenAnswer(invocation -> invocation.getArgument(1));
        // Permissive by default (equivalent to "no tenant configuration, ceiling wide open") so the
        // pre-existing tests keep exercising what they were written for; tests that care about a
        // narrower eligible set override this stub explicitly for their credential_configuration_id.
        lenient().when(deliveryEligibilityResolver.resolveEligibleModes(anyString()))
                .thenReturn(Mono.just(EnumSet.allOf(DeliveryMode.class)));
        lenient().when(issuanceCompletionRecorder.recordCompletion(anyString(), any(), anyString())).thenReturn(Mono.empty());
        // The transaction itself is not under test here: the operator hands the flow back unchanged.
        lenient().when(transactionalOperator.transactional(any(Mono.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        // Identity by default (F2): bindHolderDid only matters to the tests asserting on
        // mandatee.id/cnf coherence for an AD-8 exempt type; everyone else just needs the dataSet
        // to survive the call unchanged.
        lenient().when(genericCredentialBuilder.bindHolderDid(anyString(), anyString()))
                .thenAnswer(invocation -> invocation.getArgument(0));
        // holderDidFallbackAuditor is @Mock only so @InjectMocks can wire it; delegate to a real
        // instance wrapping the same auditService mock, so tests keep exercising the real derivation
        // (and its audit-on-fallback behaviour) exactly as when this logic lived inline here.
        HolderDidFallbackAuditor realHolderDidFallbackAuditor = new HolderDidFallbackAuditor(auditService);
        lenient().when(holderDidFallbackAuditor.deriveFromJwkCnf(anyString(), anyString(), any()))
                .thenAnswer(invocation -> realHolderDidFallbackAuditor.deriveFromJwkCnf(
                        invocation.getArgument(0), invocation.getArgument(1), invocation.getArgument(2)));
    }

    // --- Existing tests ---

    /**
     * EUD-253 FR-07: the process is stored with the organization the authorization decided -- here the
     * one a tenant administrator indicated -- and never with the mandator of the content; the
     * decision is asked with the organization of the request and the type of the profile.
     */
    @Test
    void issueCredentialShouldStoreTheOrganizationTheAuthorizationDecided() {
        ObjectNode payload = new ObjectMapper().createObjectNode();
        payload.putObject("mandator").put("organizationIdentifier", "VATES-FROM-CONTENT");
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null, null, "VATES-INDICATED");
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance("p", CONFIG_ID, profile.credentialType(), "VATES-INDICATED", payload))
                .thenReturn(Mono.just(new IssuanceAuthorization(null, "VATES-INDICATED", List.of("E1", "E2"))));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        ArgumentCaptor<Issuance> saved = ArgumentCaptor.forClass(Issuance.class);
        verify(searchIdentifierIndexer).saveWithFingerprints(saved.capture());
        assertEquals("VATES-INDICATED", saved.getValue().getOrganizationIdentifier());
        verify(auditService).auditSuccess(eq("issuance.created"), eq("VATES-INDICATED"), eq("issuance"), any(), any());
    }

    @Test
    void issueCredentialShouldNotIssueWhenTheAuthorizationDenies() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any()))
                .thenReturn(Mono.error(new LearIssuancePolicyException(
                        LearIssuancePolicyException.Reason.OPERATOR_LACKS_ONBOARDING, "no power")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(LearIssuancePolicyException.class)
                .verify();

        verifyNoInteractions(genericCredentialBuilder, credentialSignerWorkflow);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void executeShouldCompleteFullIssuanceFlowWithEmailDelivery() {
        JsonNode payload = new ObjectMapper().createObjectNode().put("name", "Test");
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token-123").build();
        CredentialOfferResult offerResult = new CredentialOfferResult("openid-credential-offer://offer-uri", null);

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                issuanceId.toString(), CONFIG_ID, AUTHORIZATION_CODE,
                EMAIL, "email", "refresh-token-123", BASE_URL))
                .thenReturn(Mono.just(offerResult));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> {
                    assertNotNull(response.credentialOfferUri());
                    assertNull(response.signedCredential());
                })
                .verifyComplete();

        verify(searchIdentifierIndexer).saveWithFingerprints(any(Issuance.class));
        verify(credentialOfferService).createAndDeliverCredentialOffer(
                issuanceId.toString(), CONFIG_ID, AUTHORIZATION_CODE,
                EMAIL, "email", "refresh-token-123", BASE_URL);
        // A wallet offer is not an emitted credential — only the OID4VCI /credential endpoint
        // (where the wallet actually collects it) counts this leg.
        verify(credentialIssuedLogger, never()).logIssued(any());
        verify(credentialIssuedLogger, never()).logFailed(any(), any());
    }

    @Test
    void issueCredential_walletEmailDelivery_stagesIssuanceRequestedInTheTransactionOfTheDraft() {
        // Arrange
        JsonNode payload = new ObjectMapper().createObjectNode();
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        Instant offerExpiry = Instant.parse("2026-10-21T10:10:00Z");
        arrangeWalletLeg(request, issuanceId, new CredentialOfferResult("offer-uri", null, offerExpiry));
        when(credentialOfferService.newOfferExpiry()).thenReturn(offerExpiry);

        // Act
        Mono<IssuanceResponse> issued = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert
        StepVerifier.create(issued).expectNextCount(1).verifyComplete();
        AuditEntry requested = auditTrail.staged().getFirst();
        assertEquals(AuditEventType.ISSUANCE_REQUESTED, requested.type());
        assertEquals(AuditResult.SUCCESS, requested.result());
        assertEquals("email", requested.details().get("delivery_method"));
        assertEquals(CONFIG_ID, requested.details().get("attestation_type"));
        assertEquals("ThirdParty", requested.details().get("issuance_mode"));
        assertEquals(offerExpiry, requested.details().get("offer_expires_at"));
        // The checks before and after the permission run under the request ("p"), the draft under its issuance id.
        assertEquals(3, auditTrail.correlationIds().size());
        assertEquals(List.of("p", "p"), auditTrail.correlationIds().subList(0, 2));
        assertNotEquals("p", auditTrail.correlationIds().get(2));
    }

    @Test
    void issueCredential_walletEmailDeliveryWithMailSent_stagesInitialOfferSentSuccess() {
        // Arrange
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        Instant offerExpiry = Instant.parse("2026-10-21T10:10:00Z");
        arrangeWalletLeg(request, UUID.randomUUID(), new CredentialOfferResult("offer-uri", null, offerExpiry));

        // Act
        Mono<IssuanceResponse> issued = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert
        StepVerifier.create(issued).expectNextCount(1).verifyComplete();
        AuditEntry offerSent = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditEventType.CREDENTIAL_OFFER_SENT, offerSent.type());
        assertEquals(AuditResult.SUCCESS, offerSent.result());
        assertEquals("Initial", offerSent.details().get("offer_kind"));
        assertEquals(EMAIL, offerSent.details().get("recipient_email"));
        assertEquals(offerExpiry, offerSent.details().get("offer_expires_at"));
    }

    @Test
    void issueCredential_walletEmailDeliveryWithMailBounced_stagesOfferSentFailureWithMailDeliveryFailed() {
        // Arrange
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        arrangeWalletLeg(request, UUID.randomUUID(), new CredentialOfferResult("offer-uri", "smtp refused", null));

        // Act
        Mono<IssuanceResponse> issued = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert: a bounced offer email is a failed delivery (EUD-254), and the failed send is still traced
        StepVerifier.create(issued)
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.DELIVERY_FAILED, EmailCommunicationException.class))
                .verify();
        AuditEntry offerSent = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.FAILURE, offerSent.result());
        assertEquals("MailDeliveryFailed", offerSent.reason());
    }

    @Test
    void issueCredential_walletUiDelivery_stagesNoOfferSentBecauseNoMailGoesOut() {
        // Arrange
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        arrangeWalletLeg(request, UUID.randomUUID(), new CredentialOfferResult("offer-uri", null, null));

        // Act
        Mono<IssuanceResponse> issued = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert
        StepVerifier.create(issued).expectNextCount(1).verifyComplete();
        assertTrue(auditTrail.stagedInNewTransaction().isEmpty());
        assertEquals("ui", auditTrail.staged().getFirst().details().get("delivery_method"));
        assertFalse(auditTrail.staged().getFirst().details().containsKey("offer_expires_at"));
    }

    private void arrangeWalletLeg(IssuanceRequest request, UUID issuanceId, CredentialOfferResult offerResult) {
        JsonNode payload = request.payload();
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token").build();
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(offerResult));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
    }

    @Test
    void issueCredential_withEnabledCatalogEntry_buildsTheCredentialWithThatEntry() {
        JsonNode payload = new ObjectMapper().createObjectNode().put("name", "Test");
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CatalogEntry entry = new CatalogEntry(CONFIG_ID, null, true, Set.of(DeliveryMode.EMAIL),
                new CatalogEntry.Validity(30, false, null), null, List.of(), 0, null, null);
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token-1").build();

        when(tenantCredentialProfileService.findEnabledEntry(CONFIG_ID)).thenReturn(Mono.just(entry));
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, entry, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        verify(genericCredentialBuilder).buildCredential(profile, payload, entry, null);
    }

    // --- EUD-268: requested validity (EUD-254 FR-06, §5) ---

    private static CatalogEntry entryWithValidity(boolean requesterCanSetDates, Integer maxDays) {
        return new CatalogEntry(CONFIG_ID, null, true, Set.of(DeliveryMode.EMAIL),
                new CatalogEntry.Validity(30, requesterCanSetDates, maxDays), null, List.of(), 0, null, null);
    }

    private static ObjectNode payloadWithDates(String validFrom, String validUntil) {
        return new ObjectMapper().createObjectNode().put("name", "Test")
                .put("validFrom", validFrom).put("validUntil", validUntil);
    }

    @Test
    void issueCredentialShouldIssueForTheRequestedWindowWhenTheEntryAllowsIt() {
        ObjectNode payload = payloadWithDates("2030-01-01T00:00:00Z", "2030-03-01T00:00:00Z");
        JsonNode withoutDates = new ObjectMapper().createObjectNode().put("name", "Test");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CatalogEntry entry = entryWithValidity(true, 365);
        es.in2.issuer.backend.shared.domain.model.dto.ValidityWindow window =
                new es.in2.issuer.backend.shared.domain.model.dto.ValidityWindow(
                        Instant.parse("2030-01-01T00:00:00Z"), Instant.parse("2030-03-01T00:00:00Z"));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).credentialOfferRefreshToken("rt").build();

        when(tenantCredentialProfileService.findEnabledEntry(CONFIG_ID)).thenReturn(Mono.just(entry));
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, withoutDates)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, withoutDates, entry, window))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        // The schema and the authorization see the payload without the dates; the builder gets the window.
        verify(payloadSchemaValidator).validate(CONFIG_ID, withoutDates);
        verify(powerAuthorizationService).authorizeIssuance(any(), any(), any(), any(), eq(withoutDates));
        verify(genericCredentialBuilder).buildCredential(profile, withoutDates, entry, window);
    }

    @Test
    void issueCredentialShouldIgnoreTheDatesWhenTheEntryDoesNotAllowThem() {
        ObjectNode payload = payloadWithDates("2030-01-01T00:00:00Z", "2099-01-01T00:00:00Z");
        JsonNode withoutDates = new ObjectMapper().createObjectNode().put("name", "Test");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CatalogEntry entry = entryWithValidity(false, null);
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).credentialOfferRefreshToken("rt").build();

        when(tenantCredentialProfileService.findEnabledEntry(CONFIG_ID)).thenReturn(Mono.just(entry));
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, withoutDates)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, withoutDates, entry, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        verify(genericCredentialBuilder).buildCredential(profile, withoutDates, entry, null);
    }

    @Test
    void issueCredentialShouldRejectAValidityAboveTheMaximumWithoutCreatingAnything() {
        ObjectNode payload = payloadWithDates("2030-01-01T00:00:00Z", "2031-06-01T00:00:00Z");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);

        when(tenantCredentialProfileService.findEnabledEntry(CONFIG_ID)).thenReturn(Mono.just(entryWithValidity(true, 365)));
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(eq(CONFIG_ID), any())).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(es.in2.issuer.backend.issuance.domain.exception.InvalidValidityException.class)
                .verify();

        verifyNoInteractions(genericCredentialBuilder, credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    /** EUD-254 §3: the grant is checked before the validity, so it decides the error. */
    @Test
    void issueCredentialShouldReportTheGrantTypeBeforeTheValidity() {
        ObjectNode payload = payloadWithDates("2030-01-01T00:00:00Z", "2029-01-01T00:00:00Z");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, "client_credentials");

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(eq(CONFIG_ID), any())).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidGrantTypeException.class)
                .verify();
    }

    @Test
    void executeShouldRejectUnknownCredentialType() {
        IssuanceRequest request = new IssuanceRequest("UnknownType", new ObjectMapper().createObjectNode(), null, EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId("UnknownType")).thenReturn(null);
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(CredentialTypeUnsupportedException.class)
                .verify();

        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditEventType.ISSUANCE_ATTEMPT_FAILED, refused.type());
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("UnknownAttestationType", refused.reason());
        assertEquals("issuance:p", refused.resource());
        assertEquals(List.of("p"), auditTrail.correlationIds());
    }

    @Test
    void executeShouldReportAPayloadThatBreaksTheSchemaAsInvalidRequestData() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, null, EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload))
                .thenReturn(Mono.error(new PayloadValidationException("invalid", List.of())));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(PayloadValidationException.class)
                .verify();

        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("InvalidRequestData", refused.reason());
        assertEquals(Map.of("email", EMAIL), refused.details().get("holder"));
    }

    // --- EUD-254 FR-12, AC-18: the organization indicated must be of the tenant ---

    private static final IssuanceAuthorization ON_BEHALF_AUTHORIZATION =
            new IssuanceAuthorization(null, "VATES-Z00000000", List.of("E1", "E2"));

    private IssuanceRequest onBehalfRequest(JsonNode payload) {
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), eq("VATES-Z00000000"), any()))
                .thenReturn(Mono.just(ON_BEHALF_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
        return new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null).withOrganization("VATES-Z00000000");
    }

    /** Review of EUD-268: VATES-Z00000000 is not of the tenant, so nothing is created and the refusal is traced. */
    @Test
    void anOrganizationThatIsNotOfTheTenantIsRejectedAfterThePermission() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = onBehalfRequest(payload);
        when(tenantOrganizationService.requireOrganizationOfTenant("VATES-Z00000000"))
                .thenReturn(Mono.error(new UnknownOrganizationException("not of the tenant")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(UnknownOrganizationException.class)
                .verify();

        verifyNoInteractions(genericCredentialBuilder, issuanceService, searchIdentifierIndexer, credentialOfferService, statusListWorkflow);
        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("InvalidRequestData", refused.reason());
    }

    @Test
    void anOrganizationOfTheTenantGoesOnToTheDelivery() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = onBehalfRequest(payload);
        when(tenantOrganizationService.requireOrganizationOfTenant("VATES-Z00000000")).thenReturn(Mono.empty());
        when(genericCredentialBuilder.buildCredential(any(), any(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("stop after the checks")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMessage("stop after the checks")
                .verify();

        verify(tenantOrganizationService).requireOrganizationOfTenant("VATES-Z00000000");
    }

    /** Without E2 the process is the caller's: there is no other organization to check. */
    @Test
    void theCallersOwnOrganizationIsNotChecked() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(any(), any(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("stop after the checks")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMessage("stop after the checks")
                .verify();

        verifyNoInteractions(tenantOrganizationService);
    }

    /** Review of EUD-268: the refusals the contract added leave their trace too, before the permission... */
    @Test
    void executeShouldReportAListOfModesAsInvalidRequestData() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email,ui", EMAIL, null);
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidDeliveryModeException.class)
                .verify();

        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("InvalidRequestData", refused.reason());
    }

    /** ...and after it: the grant, the validity and the holder key are checked once the permission is granted. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
            "client_credentials, 2030-01-01T00:00:00Z, 2031-01-01T00:00:00Z",
            ", 2030-01-01T00:00:00Z, 2029-01-01T00:00:00Z"})
    void executeShouldReportARefusalAfterThePermissionAsInvalidRequestData(String grantType, String from, String until) {
        ObjectNode payload = payloadWithDates(from, until);
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, grantType);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(eq(CONFIG_ID), any())).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        lenient().when(tenantCredentialProfileService.findEnabledEntry(CONFIG_ID))
                .thenReturn(Mono.just(entryWithValidity(true, 400)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> e instanceof InvalidGrantTypeException
                        || e instanceof es.in2.issuer.backend.issuance.domain.exception.InvalidValidityException)
                .verify();

        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("InvalidRequestData", refused.reason());
        verifyNoInteractions(issuanceService, searchIdentifierIndexer, credentialOfferService);
    }

    /**
     * EUD-254 FR-07 and §3 (EUD-268 task 11): a type the tenant has not enabled is unsupported like an
     * unknown one, before the schema and the decision point -- not a 403 of the decision point.
     */
    @Test
    void issueCredentialShouldRejectATypeNotEnabledInTheTenantBeforeTheSchemaAndTheDecision() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(tenantCredentialProfileService.isProfileAllowed(CONFIG_ID)).thenReturn(Mono.just(false));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(CredentialTypeUnsupportedException.class)
                .verify();

        verifyNoInteractions(payloadSchemaValidator, powerAuthorizationService, issuanceService, searchIdentifierIndexer, credentialOfferService);
    }

    /** Bootstrap issuance is not the contract's: it keeps the 409 of the eligible delivery modes. */
    @Test
    void issueCredentialWithoutAuthorizationShouldNotCheckTheTypeAgainstTheCatalogUpFront() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(deliveryEligibilityResolver.resolveEligibleModes(CONFIG_ID))
                .thenReturn(Mono.error(new CredentialConfigurationNotEnabledException("not enabled")));

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL))
                .expectError(CredentialConfigurationNotEnabledException.class)
                .verify();

        verify(tenantCredentialProfileService, never()).isProfileAllowed(anyString());
    }

    @Test
    void issueCredentialWithoutAuthorizationShouldSkipPdp() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token-456").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL))
                .assertNext(response -> assertNotNull(response))
                .verifyComplete();

        verifyNoInteractions(powerAuthorizationService);
        assertEquals(List.of("issuer-bootstrap"), auditTrail.systemScopes());
    }

    @Test
    void issueCredentialShouldValidateAuthorizeAndBuildWithTheNormalizedPayload() throws Exception {
        // Arrange
        UUID issuanceId = UUID.randomUUID();
        ObjectMapper mapper = new ObjectMapper();
        JsonNode received = mapper.readTree("{\"mandator\":{\"organizationIdentifier\":\"VATES-A1\",\"serialNumber\":null}}");
        JsonNode normalized = mapper.readTree("{\"mandator\":{\"organizationIdentifier\":\"VATES-A1\"}}");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, received, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token").build();

        when(issuancePayloadNormalizer.normalize(CONFIG_ID, received)).thenReturn(normalized);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, normalized)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(eq("p"), eq(CONFIG_ID), eq(profile.credentialType()),
                isNull(), eq(normalized))).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, normalized, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        // Act
        var result = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert
        StepVerifier.create(result)
                .assertNext(Assertions::assertNotNull)
                .verifyComplete();

        verify(payloadSchemaValidator).validate(CONFIG_ID, normalized);
        verify(powerAuthorizationService).authorizeIssuance(eq("p"), eq(CONFIG_ID), eq(profile.credentialType()),
                isNull(), eq(normalized));
        verify(genericCredentialBuilder).buildCredential(profile, normalized, null, null);
    }

    @Test
    void issueCredentialWithoutAuthorizationShouldValidateAndBuildWithTheNormalizedPayload() throws Exception {
        // Arrange
        UUID issuanceId = UUID.randomUUID();
        ObjectMapper mapper = new ObjectMapper();
        JsonNode received = mapper.readTree("{\"mandator\":{\"organizationIdentifier\":\"VATES-A1\",\"serialNumber\":\"\"}}");
        JsonNode normalized = mapper.readTree("{\"mandator\":{\"organizationIdentifier\":\"VATES-A1\"}}");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, received, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token").build();

        when(issuancePayloadNormalizer.normalize(CONFIG_ID, received)).thenReturn(normalized);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, normalized)).thenReturn(Mono.empty());
        when(genericCredentialBuilder.buildCredential(profile, normalized, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));

        // Act
        var result = workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL);

        // Assert
        StepVerifier.create(result)
                .assertNext(Assertions::assertNotNull)
                .verifyComplete();

        verify(payloadSchemaValidator).validate(CONFIG_ID, normalized);
        verify(genericCredentialBuilder).buildCredential(profile, normalized, null, null);
    }

    @Test
    void issueCredentialShouldNotNormalizeWhenTheRequestIsRejected() {
        // Arrange
        IssuanceRequest request = new IssuanceRequest("UnknownType", new ObjectMapper().createObjectNode(), null, EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId("UnknownType")).thenReturn(null);
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        // Act
        var result = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert
        StepVerifier.create(result)
                .expectError(CredentialTypeUnsupportedException.class)
                .verify();
        verifyNoInteractions(issuancePayloadNormalizer);
    }

    @Test
    void issueCredentialWithoutAuthorizationShouldNotNormalizeWhenTheRequestIsRejected() {
        // Arrange
        IssuanceRequest request = new IssuanceRequest("UnknownType", new ObjectMapper().createObjectNode(), "email", EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId("UnknownType")).thenReturn(null);

        // Act
        var result = workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL);

        // Assert
        StepVerifier.create(result)
                .expectError(CredentialTypeUnsupportedException.class)
                .verify();
        verifyNoInteractions(issuancePayloadNormalizer);
    }

    @Test
    void issueCredentialShouldFailWhenTheNormalizerReturnsNull() {
        // Arrange
        JsonNode payload = new ObjectMapper().createObjectNode().put("name", "Test");
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(issuancePayloadNormalizer.normalize(CONFIG_ID, payload)).thenReturn(null);
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        // Act
        var result = withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL));

        // Assert
        StepVerifier.create(result)
                .expectError(NullPointerException.class)
                .verify();
        verifyNoInteractions(payloadSchemaValidator);
    }

    // --- New tests ---

    /**
     * EUD-244 on the single delivery flow: a direct delivery whose signature fails is answered as
     * {@code signing_failed} and leaves its {@code IssuanceAttemptFailed} with the catalogue reason. The
     * raw provider message ("https://qtsp.internal") only travels as the cause, to the log.
     */
    @Test
    void directDeliveryWithFailedSigning_stagesAnAttemptFailedWithSigningFailed() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.error(new RuntimeException("Remote signing provider at https://qtsp.internal timed out")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.SIGNING_FAILED, RuntimeException.class))
                .verify();

        AuditEntry attemptFailed = auditTrail.stagedInNewTransaction().stream()
                .filter(entry -> entry.type() == AuditEventType.ISSUANCE_ATTEMPT_FAILED)
                .findFirst().orElseThrow();
        assertEquals(AuditResult.FAILURE, attemptFailed.result());
        assertEquals("SigningFailed", attemptFailed.reason());
        assertEquals("direct", attemptFailed.details().get("delivery_method"));
        assertEquals(CONFIG_ID, attemptFailed.details().get("attestation_type"));
        assertEquals(Map.of("email", EMAIL), attemptFailed.details().get("holder"));
    }

    /**
     * Review of EUD-268: the delivery value is part of the form of the request (design §2, step 5), so a
     * list of modes is invalid_delivery_mode even when the payload would also fail its schema -- and
     * nothing after the form (type, schema, permission) is consulted.
     */
    @Test
    void aListOfModesIsRejectedBeforeTheTypeTheSchemaAndThePermission() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email,ui", EMAIL, null);
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidDeliveryModeException.class)
                .verify();

        verifyNoInteractions(credentialProfileRegistry, tenantCredentialProfileService, payloadSchemaValidator,
                powerAuthorizationService);
    }

    /**
     * Review of EUD-268: the issuer of the attestation is read from the signing configuration and its
     * certificate before anything is reserved. When that dependency does not answer (an own key whose
     * certificate cannot be read), the delivery is signing_failed -- a 503 with Retry-After -- like a failed
     * signature, not the generic 500; no status list entry is reserved and nothing is saved.
     */
    @Test
    void directDeliveryWhoseIssuerCannotBeBound_isSigningFailed() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.error(new IllegalStateException("Unable to execute HTTP request: Connect to localstack:4566 failed")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.SIGNING_FAILED, IllegalStateException.class))
                .verify();

        verifyNoInteractions(statusListWorkflow, credentialSignerWorkflow, issuanceService, searchIdentifierIndexer);
        AuditEntry attemptFailed = auditTrail.stagedInNewTransaction().stream()
                .filter(entry -> entry.type() == AuditEventType.ISSUANCE_ATTEMPT_FAILED)
                .findFirst().orElseThrow();
        assertEquals("SigningFailed", attemptFailed.reason());
    }

    @Test
    void directDeliveryWithoutASigningConfiguration_reportsInvalidConfiguration() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.error(new SigningException(SigningFailureReason.NO_CONFIGURATION, "no configuration")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.SIGNING_FAILED, SigningException.class))
                .verify();

        AuditEntry attemptFailed = auditTrail.stagedInNewTransaction().stream()
                .filter(entry -> entry.type() == AuditEventType.ISSUANCE_ATTEMPT_FAILED)
                .findFirst().orElseThrow();
        assertEquals(AuditResult.FAILURE, attemptFailed.result());
        assertEquals("InvalidConfiguration", attemptFailed.reason());
    }

    /**
     * A failed save of the direct process -- or of its audit events, in the same transaction -- is
     * {@code persistence_failed}. It has no reason in the catalogue, so no attempt that failed is staged.
     */
    @Test
    void directDeliveryWithFailedPersistence_isPersistenceFailedAndStagesNoAttemptFailed() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just("signed-jwt"));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class)))
                .thenReturn(Mono.error(new RuntimeException("relation \"tenant_cgcom.issuance\" violates constraint")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.PERSISTENCE_FAILED, RuntimeException.class))
                .verify();

        assertTrue(auditTrail.stagedInNewTransaction().stream()
                .noneMatch(entry -> entry.type() == AuditEventType.ISSUANCE_ATTEMPT_FAILED),
                "a persistence failure has no reason in the catalogue, so it is not reported as an attempt that failed");
    }

    /**
     * FR-11, the other side of it: nothing was delivered, so this is not a partial outcome. The
     * original failure is re-raised and rendered as its own problem detail -- flattening it into a
     * body of failures would hide the cause behind a status with no explanation.
     */
    @Test
    void directOnlyDeliveryThatFailsShouldPropagateTheErrorRatherThanAPartialResponse() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.error(new IllegalStateException("QTSP unavailable")));
        // Code-review W1: release is now attempted even when allocateEntry itself is what failed --
        // a no-op in production (nothing was ever allocated), but still invoked, so it must be stubbed.
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> deliveryFailed(DeliveryErrorCode.STATUS_LIST_UNAVAILABLE, IllegalStateException.class).test(e)
                        && "QTSP unavailable".equals(e.getCause().getMessage()))
                .verify();

        verifyNoInteractions(credentialOfferService);
        verifyNoInteractions(issuanceCompletionRecorder);
    }

    /**
     * The direct mode signs inside the issuance request, so it needs a caller token: the credential
     * signature demands one (a blank {@code SigningContext.token} is a {@code SigningException}) and
     * allocating a status list entry rejects a null one outright. Reading it from {@code X-Id-Token}
     * conflated an optional identity assertion with the caller's bearer credential, so every direct
     * issuance of a profile that requires no {@code X-Id-Token} -- which is all of them but
     * VerifiableCertification -- died on {@code NullPointerException: token cannot be null}.
     */
    @Test
    void directDeliveryWithoutAnIdTokenShouldStillSignUsingTheCallerBearerToken() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        StatusListEntry statusEntry = statusListEntry();
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), eq(BEARER_TOKEN), eq(BASE_URL)))
                .thenReturn(Mono.just(statusEntry));
        when(genericCredentialBuilder.injectCredentialStatus(eq("enriched-data-set"), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), eq("enriched-with-status"), eq(CONFIG_ID),
                anyString(), isNull(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        // Both consumers get the bearer token, never the (absent) X-Id-Token.
        verify(statusListWorkflow).allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), eq(BEARER_TOKEN), eq(BASE_URL));
        verify(credentialSignerWorkflow).signCredential(eq(BEARER_TOKEN), anyString(), anyString(),
                anyString(), isNull(), anyString(), anyString());
    }

    @Test
    void directDeliveryShouldSignAndReturnCredentialWithValidStatusWhenValidFromIsPast() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        StatusListEntry statusEntry = statusListEntry();
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusEntry));
        when(genericCredentialBuilder.injectCredentialStatus(eq("enriched-data-set"), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), eq("enriched-with-status"), eq(CONFIG_ID),
                anyString(), isNull(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> {
                    assertEquals("signed-jwt", response.signedCredential());
                    assertNull(response.credentialOfferUri());
                    assertNotNull(response.deliveryResults());
                    assertEquals(1, response.deliveryResults().size());
                    assertEquals("direct", response.deliveryResults().get(0).mode());
                    assertEquals(DeliveryResult.DeliveryOutcome.DELIVERED, response.deliveryResults().get(0).status());
                    assertNull(response.deliveryResults().get(0).error());
                })
                .verifyComplete();

        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i -> i.getCredentialStatus() == CredentialStatusEnum.VALID));
        verifyNoInteractions(credentialOfferService);
        verify(credentialIssuedLogger).logIssued(CONFIG_ID);
        verify(credentialIssuedLogger, never()).logFailed(any(), any());
    }

    /** The signing configuration changed after bindIssuer, so the issuer is bound again. */
    @Test
    void directDeliveryWhoseSigningConfigurationChanges_bindsTheIssuerAgainAndSignsOnce() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.error(new SigningConfigurationChangedException()))
                .thenReturn(Mono.just("signed-jwt"));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class)))
                .thenReturn(Mono.just(Issuance.builder().issuanceId(UUID.randomUUID()).build()));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        verify(genericCredentialBuilder, times(2)).bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL));
        verify(statusListWorkflow, times(1)).releaseEntry(anyString(), anyString());
        verify(searchIdentifierIndexer, times(1)).saveWithFingerprints(any(Issuance.class));
    }

    @Test
    void directDeliveryShouldReportTheCompletionAsDirectWithoutAWalletExchange() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(eq("enriched-data-set"), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), eq("enriched-with-status"), eq(CONFIG_ID),
                anyString(), isNull(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class)))
                .thenReturn(Mono.just(Issuance.builder().issuanceId(UUID.randomUUID()).build()));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectNextCount(1)
                .verifyComplete();

        verify(issuanceCompletionRecorder).recordCompletion(anyString(), argThat(completion ->
                CONFIG_ID.equals(completion.attestationType())
                        && "direct".equals(completion.deliveryMethod())
                        && EMAIL.equals(completion.holder().email())
                        && completion.walletInteraction() == null
                        && completion.validFrom().equals(buildResult.validFrom().toInstant())), eq("signed-jwt"));
        // The process of a direct issuance is created already delivered, so its request goes with it.
        AuditEntry requested = auditTrail.staged().getFirst();
        assertEquals(AuditEventType.ISSUANCE_REQUESTED, requested.type());
        assertEquals("direct", requested.details().get("delivery_method"));
        assertFalse(requested.details().containsKey("offer_expires_at"));
    }

    @Test
    void directDeliveryShouldSignAndReturnCredentialWithIssuedStatusWhenValidFromIsFuture() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().plusSeconds(86400));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i -> i.getCredentialStatus() == CredentialStatusEnum.ISSUED));
    }

    /**
     * EUD-406 AC-05 (EUD-254 step 12, AD-9). The ceiling no longer takes {@code direct} away from a bound
     * type: there the request holder key is the only source of the cnf, so a missing one is a bad
     * request answered before anything is created, and its refusal leaves its trace.
     */
    @Test
    void directDeliveryOfBoundTypeWithoutHolderKeyShouldFailWith400AndCreateNothing() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileBound());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> e instanceof InvalidHolderKeyException
                        && e.getMessage().contains("direct delivery mode"))
                .verify();

        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("InvalidRequestData", refused.reason());
        verifyNoInteractions(issuanceService, searchIdentifierIndexer, credentialOfferService,
                credentialSignerWorkflow, statusListWorkflow);
    }

    /**
     * EUD-406 AC-12 (EUD-254 step 12). A bound type delivered direct with a valid EC P-256 public key is
     * issued and signed with the cnf of that key, its holder DID bound into mandatee.id.
     */
    @Test
    void directDeliveryOfBoundTypeWithHolderKeyShouldSignWithCnfAndPersist() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileBound();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), eq("enriched-with-status"), eq(CONFIG_ID),
                anyString(), anyMap(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> cnfCaptor = ArgumentCaptor.forClass(Map.class);
        verify(credentialSignerWorkflow).signCredential(any(), any(), any(), any(),
                cnfCaptor.capture(), any(), any());
        assertTrue(cnfCaptor.getValue().containsKey("jwk"));
        verify(genericCredentialBuilder).bindHolderDid(eq("enriched-data-set"), argThat(did -> did.startsWith("did:key:z")));
        verifyNoInteractions(credentialOfferService);
    }

    @Test
    void directDeliveryOfCnfRequiredTypeWithConfigButNoHolderKeyShouldFailWith400() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileExempt();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidHolderKeyException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void directDeliveryOfCnfRequiredTypeNotEligibleShouldFailEvenWithValidHolderKey() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileWithCnf();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
        doThrow(new DeliveryModeNotEligibleException(
                "Delivery mode 'direct' is not eligible for credential type '" + CONFIG_ID + "'"))
                .when(schemaDeliveryCeiling).validateWithinCeiling(eq(CONFIG_ID), any());

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(DeliveryModeNotEligibleException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void directDeliveryOfCnfRequiredTypeWithHolderKeyShouldSignWithCnfAndPersist() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileExempt();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email,ui")));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), eq("enriched-with-status"), eq(EXEMPT_CONFIG_ID),
                anyString(), anyMap(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> cnfCaptor = ArgumentCaptor.forClass(Map.class);
        verify(credentialSignerWorkflow).signCredential(any(), any(), any(), any(),
                cnfCaptor.capture(), any(), any());
        assertNotNull(cnfCaptor.getValue());
        assertTrue(cnfCaptor.getValue().containsKey("jwk"));
        verify(searchIdentifierIndexer).saveWithFingerprints(any(Issuance.class));
        verifyNoInteractions(credentialOfferService);

        // F2: the direct leg derives the holder DID from the holder_key jwk and binds it into
        // mandatee.id, the same invariant the wallet leg already enforces from a key proof.
        verify(genericCredentialBuilder).bindHolderDid(eq("enriched-data-set"), argThat(did -> did.startsWith("did:key:z")));
    }

    // TD-09's derivation-fallback-audits case (holderDidFromCnf's private-method reflection test)
    // moved to HolderDidFallbackAuditorTest once that logic was extracted to the shared
    // HolderDidFallbackAuditor -- it's a public method there, so no reflection is needed any more.

    /**
     * Code-review W1 (F4 regression, S4). A future profile of the same machine family that
     * recovers proof_types_supported still matches HolderBindingExemption's prefix, but is no
     * longer unbound -- it now gets a real key proof through the wallet flow, and holder_key must
     * go back to being irrelevant for it. Without the {@code !profile.requiresHolderBinding()}
     * gate, this request would throw InvalidHolderKeyException for lacking a holder_key it no
     * longer needs, breaking every wallet-mode emission of that profile.
     */
    @Test
    void walletDeliveryOfExemptPrefixButNowBoundProfileShouldNotRequireHolderKey() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(EXEMPT_CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(true)
                .cryptographicBindingMethodsSupported(Set.of("did:key"))
                .proofTypesSupported(Map.of("jwt", CredentialProfile.ProofTypeConfig.builder()
                        .proofSigningAlgValuesSupported(Set.of("ES256"))
                        .build()))
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialMachine"))
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token-123").build();
        CredentialOfferResult offerResult = new CredentialOfferResult("openid-credential-offer://offer-uri", null);

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                issuanceId.toString(), EXEMPT_CONFIG_ID, "authorization_code",
                EMAIL, "email", "refresh-token-123", BASE_URL))
                .thenReturn(Mono.just(offerResult));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        ArgumentCaptor<Issuance> issuanceCaptor = ArgumentCaptor.forClass(Issuance.class);
        verify(searchIdentifierIndexer).saveWithFingerprints(issuanceCaptor.capture());
        assertNull(issuanceCaptor.getValue().getHolderCnf(), "no cnf should be built from a holder_key this profile no longer needs");
    }

    @Test
    void directDeliveryOfCnfRequiredTypeWithAmbiguousHolderKeyShouldFailWith400() {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode payload = mapper.createObjectNode();
        JsonNode ambiguous = mapper.createObjectNode()
                .put("kid", "did:key:z6Mk#key-1");
        ((com.fasterxml.jackson.databind.node.ObjectNode) ambiguous)
                .set("jwk", mapper.createObjectNode().put("kty", "EC"));
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null, ambiguous);
        CredentialProfile profile = profileExempt();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email,ui")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidHolderKeyException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    /**
     * Code-review F1a: a bare kid/x5c carries no key material this path can validate or bind to
     * mandatee.id (no wallet, no key proof), so it must be rejected the same way an ambiguous or
     * malformed holder_key is -- not silently accepted the way HolderKey.fromRequest accepts it for the
     * (unrelated) OID4VCI proof path.
     */
    @Test
    void directDeliveryOfCnfRequiredTypeWithKidHolderKeyShouldFailWith400() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        JsonNode kidOnly = new ObjectMapper().createObjectNode().put("kid", "did:key:z6Mk#key-1");
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null, kidOnly);
        CredentialProfile profile = profileExempt();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email,ui")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidHolderKeyException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void directDeliveryOfCnfRequiredTypeWithX5cHolderKeyShouldFailWith400() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        JsonNode x5cOnly = new ObjectMapper().createObjectNode()
                .set("x5c", new ObjectMapper().createArrayNode().add("MIIBcert"));
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null, x5cOnly);
        CredentialProfile profile = profileExempt();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email,ui")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidHolderKeyException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void directDeliveryOfNonCnfTypeShouldNotInjectCnfEvenIfHolderKeyPresent() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(),
                anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        verify(credentialSignerWorkflow).signCredential(any(), any(), any(), any(), isNull(), any(), any());
    }

    @Test
    void walletOnlyDeliveryOfCnfRequiredTypeShouldNotRequireHolderKey() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId)
                .credentialOfferRefreshToken("refresh-token-123").build();
        CredentialOfferResult offerResult = new CredentialOfferResult("openid-credential-offer://offer-uri", null);

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                eq(issuanceId.toString()), eq(CONFIG_ID), anyString(), eq(EMAIL), eq("email"),
                eq("refresh-token-123"), eq(BASE_URL)))
                .thenReturn(Mono.just(offerResult));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        verifyNoInteractions(credentialSignerWorkflow);
    }

    @Test
    void directDeliveryOfCnfRequiredTypeShouldFailClosedWhenSignerFails() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileExempt();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email,ui")));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(any(), any(), any(), any(), anyMap(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("signer down")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.SIGNING_FAILED, IllegalStateException.class))
                .verify();

        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void directDeliveryOfCnfRequiredTypeShouldFailClosedWhenPersistenceFails() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileExempt();

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(EXEMPT_CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("direct,email,ui")));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(any(), any(), any(), any(), anyMap(), any(), any()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class)))
                .thenReturn(Mono.error(new IllegalStateException("db down")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.PERSISTENCE_FAILED, IllegalStateException.class))
                .verify();
    }

    @Test
    void directDeliveryOfCnfRequiredTypeShouldFailClosedWhenEligibilityReadFails() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null, holderKeyJwk());
        CredentialProfile profile = profileWithCnf();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(CONFIG_ID))
                .thenReturn(Mono.error(new IllegalStateException("config store down")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(IllegalStateException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }


    @Test
    void issueCredentialShouldFailWithInvalidDeliveryModeWhenModeIsUnknown() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct,carrier-pigeon", EMAIL, null);

        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidDeliveryModeException.class)
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void issueCredentialShouldFailWithInvalidDeliveryModeWhenModeIsBlank() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "   ", EMAIL, null);

        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidDeliveryModeException.class)
                .verify();

        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    // --- EUD-268: grant_type closed to its two values ---

    @Test
    void issueCredentialShouldRejectAGrantTypeOtherThanItsTwoValues() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, "client_credentials");

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidGrantTypeException.class)
                .verify();

        verifyNoInteractions(genericCredentialBuilder, credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    @Test
    void issueCredentialShouldRejectAnInvalidGrantTypeEvenWithDirectDelivery() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, "refresh_token");

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidGrantTypeException.class)
                .verify();

        verifyNoInteractions(genericCredentialBuilder, credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
    }

    /** EUD-254 §3: the delivery mode is checked before the grant, so it decides the error. */
    @Test
    void issueCredentialShouldReportTheDeliveryModeBeforeTheGrantType() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "carrier-pigeon", EMAIL, "client_credentials");

        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(InvalidDeliveryModeException.class)
                .verify();
    }

    @Test
    void issueCredentialShouldPutThePreAuthorizedGrantInTheOfferAndTheProcess() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        String preAuthorized = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, preAuthorized);
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).credentialOfferRefreshToken("rt").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        ArgumentCaptor<Issuance> saved = ArgumentCaptor.forClass(Issuance.class);
        verify(searchIdentifierIndexer).saveWithFingerprints(saved.capture());
        assertEquals(preAuthorized, saved.getValue().getGrantType());
        verify(credentialOfferService).createAndDeliverCredentialOffer(any(), eq(CONFIG_ID), eq(preAuthorized),
                any(), any(), any(), any());
    }

    @Test
    void issueCredentialShouldRejectModeDisabledByTenantConfiguration() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(deliveryEligibilityResolver.resolveEligibleModes(CONFIG_ID))
                .thenReturn(Mono.just(DeliveryMode.parse("email,ui")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorSatisfies(ex -> {
                    assertInstanceOf(DeliveryModeNotEligibleException.class, ex);
                    // The tenant narrowed the ceiling to email,ui: the message must report that
                    // effective set, not the wider schema ceiling (direct,email,ui), or callers are
                    // misled about what to retry with.
                    assertEquals("Delivery mode 'direct' is not eligible for credential type '"
                            + CONFIG_ID + "'. Eligible modes: email,ui", ex.getMessage());
                })
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
    }

    @Test
    void issueCredentialShouldReportNoneEligibleWhenTenantConfigurationSharesNothingWithCeiling() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profileWithoutCnf());
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        // Ceiling narrowed to wallet-only modes (a bound type), and a stale tenant configuration
        // listing only "direct" -- it shares nothing with the ceiling, so the resolver (which applies
        // the intersection itself, EC-09) reports the effective eligible set as empty.
        when(deliveryEligibilityResolver.resolveEligibleModes(CONFIG_ID))
                .thenReturn(Mono.just(Set.of()));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorSatisfies(ex -> {
                    assertInstanceOf(DeliveryModeNotEligibleException.class, ex);
                    assertEquals("Delivery mode 'email' is not eligible for credential type '"
                            + CONFIG_ID + "'. Eligible modes: none", ex.getMessage());
                })
                .verify();

        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
    }

    /** Stubs the collaborators of a successful direct leg; the saved process is the one it was given. */
    private void stubSuccessfulDirectLeg(CredentialProfile profile, JsonNode payload) {
        stubSuccessfulDirectLeg(profile, payload, Mono.just("signed-jwt"));
    }

    /** Same, with the answers of the successive signatures. */
    @SafeVarargs
    private void stubSuccessfulDirectLeg(CredentialProfile profile, JsonNode payload, Mono<String> firstSignature,
                                         Mono<String>... nextSignatures) {
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(firstSignature, nextSignatures);
        when(searchIdentifierIndexer.saveWithFingerprints(argThat(i -> i != null && i.getCredentialStatus() != CredentialStatusEnum.DRAFT)))
                .thenAnswer(invocation -> Mono.just(invocation.getArgument(0)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
    }

    private String savedDirectIssuanceId() {
        ArgumentCaptor<Issuance> saved = ArgumentCaptor.forClass(Issuance.class);
        verify(searchIdentifierIndexer, atLeastOnce()).saveWithFingerprints(saved.capture());
        return saved.getAllValues().stream()
                .filter(i -> i.getCredentialStatus() != CredentialStatusEnum.DRAFT)
                .findFirst().orElseThrow()
                .getIssuanceId().toString();
    }

    @Test
    void directOnly_responseCarriesTheDirectProcessId() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        stubSuccessfulDirectLeg(profileWithoutCnf(), payload);

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals(savedDirectIssuanceId(), response.issuanceId()))
                .verifyComplete();
    }

    @Test
    void directOnly_signingConfigurationChanged_retriesWithTheSameProcessAndSavesItOnce() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        // The first signature finds the tenant's key replaced (EUD-289): SigningConfigScope runs the leg again.
        stubSuccessfulDirectLeg(profileWithoutCnf(), payload,
                Mono.error(new SigningConfigurationChangedException()), Mono.just("signed-jwt"));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> {
                    ArgumentCaptor<String> signedFor = ArgumentCaptor.forClass(String.class);
                    verify(credentialSignerWorkflow, times(2)).signCredential(eq(BEARER_TOKEN), anyString(),
                            anyString(), anyString(), isNull(), signedFor.capture(), anyString());
                    // Both attempts sign for the same process, the one saved once and returned for Location.
                    assertEquals(signedFor.getAllValues().get(0), signedFor.getAllValues().get(1));
                    verify(searchIdentifierIndexer, times(1)).saveWithFingerprints(
                            argThat(i -> i != null && i.getCredentialStatus() != CredentialStatusEnum.DRAFT));
                    assertEquals(savedDirectIssuanceId(), response.issuanceId());
                    assertEquals(signedFor.getValue(), response.issuanceId());
                })
                .verifyComplete();
    }

    @Test
    void uiDeliveryShouldReturnCredentialOfferUriWithoutSignedCredential() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt-ui").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                eq(issuanceId.toString()), eq(CONFIG_ID), any(), eq(EMAIL), eq("ui"), eq("rt-ui"), eq(BASE_URL)))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> {
                    assertNotNull(response.credentialOfferUri());
                    assertNull(response.signedCredential());
                    assertNotNull(response.deliveryResults());
                    assertEquals(1, response.deliveryResults().size());
                    assertEquals("ui", response.deliveryResults().get(0).mode());
                    assertEquals(DeliveryResult.DeliveryOutcome.DISPATCHED, response.deliveryResults().get(0).status());
                })
                .verifyComplete();

        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i -> i.getCredentialStatus() == CredentialStatusEnum.DRAFT));
        verifyNoInteractions(credentialSignerWorkflow, statusListWorkflow);
        verify(credentialIssuedLogger, never()).logIssued(any());
        verify(credentialIssuedLogger, never()).logFailed(any(), any());
    }

    // --- EUD-268: one delivery flow -- a failed delivery is an error, never a per-mode result ---

    /** Stubs a wallet leg whose offer is {@code offer}; returns the id of the draft it stores. */
    private String stubWalletLeg(String mode, JsonNode payload, Mono<CredentialOfferResult> offer) {
        CredentialProfile profile = profileWithoutCnf();
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).credentialOfferRefreshToken("rt").build();
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), eq(mode), any(), any()))
                .thenReturn(offer);
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
        return savedIssuance.getIssuanceId().toString();
    }

    // --- EUD-254 design AD-4: the draft of a failed offer is withdrawn, not left pending ---

    @Test
    void aBouncedOfferEmailWithdrawsTheDraft() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        String draftId = stubWalletLeg("email", payload,
                Mono.just(new CredentialOfferResult(null, "mail server unavailable")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.DELIVERY_FAILED, EmailCommunicationException.class))
                .verify();

        verify(issuanceService).withdrawIssuance(draftId);
    }

    @Test
    void anOfferThatFailsWithdrawsTheDraft() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        String draftId = stubWalletLeg("ui", payload, Mono.error(new IllegalStateException("offer cache unavailable")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.DELIVERY_FAILED, IllegalStateException.class))
                .verify();

        verify(issuanceService).withdrawIssuance(draftId);
    }

    /** Best effort: a failed withdrawal never hides the delivery error the caller has to get. */
    @Test
    void aWithdrawalThatFailsStillAnswersTheDeliveryError() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        String draftId = stubWalletLeg("ui", payload, Mono.error(new IllegalStateException("offer cache unavailable")));
        when(issuanceService.withdrawIssuance(draftId)).thenReturn(Mono.error(new IllegalStateException("database down")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> deliveryFailed(DeliveryErrorCode.DELIVERY_FAILED, IllegalStateException.class).test(e)
                        && "offer cache unavailable".equals(e.getCause().getMessage()))
                .verify();
    }

    @Test
    void aSuccessfulOfferWithdrawsNothing() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        stubWalletLeg("ui", payload, Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectNextCount(1)
                .verifyComplete();

        verify(issuanceService, never()).withdrawIssuance(anyString());
    }

    @Test
    void emailDeliveryWhoseEmailBouncedShouldFailInsteadOfReportingAFailedMode() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        stubWalletLeg("email", payload, Mono.just(new CredentialOfferResult(null, "mail server unavailable")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.DELIVERY_FAILED, EmailCommunicationException.class))
                .verify();
    }

    @Test
    void uiDeliveryWhoseOfferFailsShouldPropagateTheError() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        stubWalletLeg("ui", payload, Mono.error(new IllegalStateException("offer cache unavailable")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> deliveryFailed(DeliveryErrorCode.DELIVERY_FAILED, IllegalStateException.class).test(e)
                        && "offer cache unavailable".equals(e.getCause().getMessage()))
                .verify();
    }

    @Test
    void walletDeliveryWhoseProcessCannotBeStoredShouldFailWithPersistenceFailed() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class)))
                .thenReturn(Mono.error(new IllegalStateException("relation tenant_a.issuance does not exist")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.PERSISTENCE_FAILED, IllegalStateException.class))
                .verify();

        // No offer is created or sent, and nothing is withdrawn, for a process that was never stored.
        verify(credentialOfferService, never()).createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any());
        verify(issuanceService, never()).withdrawIssuance(anyString());
    }

    /** The delivery failed with {@code code}, keeping the original failure as its cause. */
    private static java.util.function.Predicate<Throwable> deliveryFailed(DeliveryErrorCode code,
                                                                          Class<? extends Throwable> cause) {
        return e -> e instanceof DeliveryFailedException failed
                && failed.code() == code
                && cause.isInstance(failed.getCause());
    }

    @Test
    void walletDeliveryThatDoesNotAnswerInTimeShouldTimeOut() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "ui", EMAIL, null);
        String draftId = stubWalletLeg("ui", payload, Mono.never());

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(deliveryFailed(DeliveryErrorCode.WALLET_DELIVERY_TIMEOUT, TimeoutException.class))
                .verify(Duration.ofSeconds(HYBRID_WALLET_TIMEOUT_SECONDS + 5L));

        // An offer that still goes out after the timeout points to a withdrawn process, which cannot be redeemed.
        verify(issuanceService).withdrawIssuance(draftId);
    }

    @Test
    void failedDeliveryShouldAuditAnIndeterminateResultAndNoPerModeOne() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        stubWalletLeg("email", payload, Mono.just(new CredentialOfferResult(null, "mail server unavailable")));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(DeliveryFailedException.class)
                .verify();

        ArgumentCaptor<DeliveryTrace> trace = ArgumentCaptor.forClass(DeliveryTrace.class);
        verify(auditService).auditDelivery(trace.capture());
        assertEquals(Set.of(DeliveryResult.failed("unknown", "indeterminate_result")), trace.getValue().results());
    }

    // --- EUD-268: one delivery mode per request ---

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {
            "email,ui", "direct,email", "email,email", "fax", "EMAIL", "", " email ", "e;mail", "email\r\nX: 1"})
    void issueCredentialShouldRejectAnythingButExactlyOneMode(String delivery) {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, delivery, EMAIL, null);

        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorSatisfies(ex -> {
                    assertInstanceOf(InvalidDeliveryModeException.class, ex);
                    assertEquals(IssuanceWorkflowImpl.INVALID_DELIVERY_MESSAGE, ex.getMessage());
                })
                .verify();

        verifyNoInteractions(genericCredentialBuilder, credentialSignerWorkflow, statusListWorkflow, credentialOfferService);
        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
        // The value sent never becomes a metric tag.
        verify(issuanceMetrics).recordError(any(), eq(CONFIG_ID), eq("invalid"));
    }

    @Test
    void issueCredentialWithoutAuthorizationShouldUseDefaultEmailDeliveryWhenDeliveryIsNull() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, null, EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt-null-delivery").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        verifyNoInteractions(powerAuthorizationService);
    }

    // TD-05: DeliveryMode.parse's IllegalArgumentException had no @ExceptionHandler registered,
    // falling through to a generic 500 instead of the 400 ES-01 requires. Both bootstrap cases below
    // now surface as InvalidDeliveryModeException, mapped to 400 by IssuanceExceptionHandler.

    @Test
    void issueCredentialWithoutAuthorizationShouldRejectNonOid4vciDeliveryMode() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        // "direct" is a valid DeliveryMode, but bootstrap issuance has no HTTP response leg to
        // deliver a direct credential through -- it requires at least one OID4VCI mode.
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL))
                .expectErrorSatisfies(ex -> {
                    assertInstanceOf(InvalidDeliveryModeException.class, ex);
                    assertEquals("Bootstrap issuance requires the email or ui delivery mode", ex.getMessage());
                })
                .verify();

        verifyNoInteractions(credentialProfileRegistry, payloadSchemaValidator, powerAuthorizationService);
    }

    @Test
    void issueCredentialWithoutAuthorizationShouldRejectUnknownDeliveryMode() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "not-a-real-mode", EMAIL, null);

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "bootstrap-token", BASE_URL))
                .expectErrorSatisfies(ex -> assertInstanceOf(InvalidDeliveryModeException.class, ex))
                .verify();

        verifyNoInteractions(credentialProfileRegistry, payloadSchemaValidator, powerAuthorizationService);
    }

    @Test
    void issueCredentialShouldPassValidationForAProfileWithoutCnf() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "VerifiableCertification"))
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt-cert").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();
    }

    @Test
    void validateRequestShouldPassWhenIssuancePolicyHasNullRules() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt-null-rules").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "token", BASE_URL))
                .assertNext(response -> assertNotNull(response))
                .verifyComplete();
    }

    @Test
    void directDeliveryShouldReturnValidStatusWhenValidFromIsNull() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = CredentialBuildResult.builder()
                .credentialDataSet("{\"credential\":\"data\"}")
                .subject("did:key:subject")
                .validFrom(null)
                .validUntil(null)
                .build();
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(StatusListFormat.class),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i -> i.getCredentialStatus() == CredentialStatusEnum.VALID));
    }

    @Test
    void directDeliveryShouldUseDefaultJwtVcJsonFormatWhenProfileFormatIsNull() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format(null)
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), eq(StatusListFormat.BITSTRING_VC),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        verify(statusListWorkflow).allocateEntry(eq(StatusPurpose.REVOCATION), eq(StatusListFormat.BITSTRING_VC),
                anyString(), anyString(), eq(BASE_URL));
    }

    @Test
    void directDeliveryShouldUseTokenJwtStatusFormatForDcSdJwtCredential() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("dc+sd-jwt")
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), eq(StatusListFormat.TOKEN_JWT),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();

        verify(statusListWorkflow).allocateEntry(eq(StatusPurpose.REVOCATION), eq(StatusListFormat.TOKEN_JWT),
                anyString(), anyString(), eq(BASE_URL));
    }

    @Test
    void oid4vciIssuanceShouldUseProvidedGrantTypeWhenNotNull() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, "urn:ietf:params:oauth:grant-type:pre-authorized_code");
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt-grant").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                any(), eq(CONFIG_ID), eq("urn:ietf:params:oauth:grant-type:pre-authorized_code"),
                eq(EMAIL), eq("email"), eq("rt-grant"), eq(BASE_URL)))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        verify(credentialOfferService).createAndDeliverCredentialOffer(
                any(), any(), eq("urn:ietf:params:oauth:grant-type:pre-authorized_code"),
                any(), any(), any(), any());
    }

    @Test
    void validateRequestShouldPassWhenIssuancePolicyHasRulesWithoutRequiredRule() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("rt-other-rule").build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));

        StepVerifier.create(workflow.issueCredentialWithoutAuthorization("p", request, "token", BASE_URL))
                .assertNext(response -> assertNotNull(response))
                .verifyComplete();
    }

    @Test
    void directIssuanceOfDcSdJwtProfileShouldPersistTheProfileCredentialFormat() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("dc+sd-jwt")
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .sdJwt(CredentialProfile.SdJwtConfig.builder()
                        .vct("LEARCredentialEmployee")
                        .sdAlg("sha-256")
                        .build())
                .build();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), eq(StatusListFormat.TOKEN_JWT),
                anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), eq("dc+sd-jwt")))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), eq(CONFIG_ID),
                eq("dc+sd-jwt"), isNull(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("signed-sd-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-sd-jwt", response.signedCredential()))
                .verifyComplete();

        // AC-04: the SD-JWT VC credential is persisted with the profile's format, not a
        // default format or another branch's.
        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i -> "dc+sd-jwt".equals(i.getCredentialFormat())));
    }

    @Test
    void oid4vciIssuanceShouldPersistTheCatalogueConfigurationIdAsCredentialType() {
        UUID issuanceId = UUID.randomUUID();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder()
                .issuanceId(issuanceId)
                .credentialOfferRefreshToken("rt-conformance")
                .build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(new CredentialOfferResult("openid-credential-offer://offer-uri", null)));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        // AC-04: the credential_configuration_id sent matches exactly the resolved catalog
        // profile -- no intermediate rewrites on the persisted entity.
        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i -> CONFIG_ID.equals(i.getCredentialType())));
    }

    @Test
    void directDeliverySignerFailureShouldFailClosed() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.error(new RuntimeException("QTSP down")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(RuntimeException.class)
                .verify();

        verify(searchIdentifierIndexer, never()).saveWithFingerprints(any());
        verify(credentialIssuedLogger).logFailed(eq(CONFIG_ID), any());
        verify(credentialIssuedLogger, never()).logIssued(any());
        verify(statusListWorkflow).releaseEntry(anyString(), anyString());
    }

    /**
     * Regression test for code-review W1: {@code injectCredentialStatus} runs right after a
     * successful {@code allocateEntry}, between the two stages the original {@code onErrorResume}
     * covered -- a malformed {@code enrichedDataSet} throwing there used to leak the entry
     * {@code allocateEntry} had just reserved, because the release only wrapped
     * {@code signCredential -> saveWithFingerprints}.
     */
    @Test
    void directDeliveryInjectCredentialStatusFailureShouldReleaseTheAllocatedEntry() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenThrow(new IllegalStateException("Failed to inject credentialStatus"));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> messageAppearsInCauseChain(e, "Failed to inject credentialStatus"))
                .verify();

        verify(statusListWorkflow).releaseEntry(anyString(), anyString());
        verifyNoInteractions(credentialSignerWorkflow);
    }

    @Test
    void directDeliverySignerFailureShouldStillFailWithOriginalErrorWhenReleaseAlsoFails() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.error(new RuntimeException("QTSP down")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString()))
                .thenReturn(Mono.error(new RuntimeException("release also failed")));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                // The signing failure gets wrapped in a DeliveryFailedException
                // upstream (resolveDirectFailureOutcome) before reaching the caller -- walk the cause
                // chain instead of asserting on one exact exception shape.
                .expectErrorMatches(e -> messageAppearsInCauseChain(e, "QTSP down"))
                .verify();

        verify(statusListWorkflow).releaseEntry(anyString(), anyString());
    }

    private static boolean messageAppearsInCauseChain(Throwable throwable, String message) {
        Throwable current = throwable;
        while (current != null) {
            if (message.equals(current.getMessage())) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    @Test
    void directDeliveryShouldInjectStatusPointerAndPersistBeforeDelivered() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(eq(StatusPurpose.REVOCATION), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(eq("enriched-data-set"), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), eq("enriched-with-status"), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals(DeliveryResult.DeliveryOutcome.DELIVERED,
                        deliveryResultFor(response, "direct").status()))
                .verifyComplete();

        verify(statusListWorkflow).allocateEntry(eq(StatusPurpose.REVOCATION), any(), anyString(), anyString(), eq(BASE_URL));
        verify(genericCredentialBuilder).injectCredentialStatus(eq("enriched-data-set"), any(), anyString());
        verify(searchIdentifierIndexer).saveWithFingerprints(argThat(i ->
                i.getCredentialStatus() == CredentialStatusEnum.VALID
                        && "enriched-with-status".equals(i.getCredentialDataSet())));
    }

    @Test
    void directDeliveryPersistenceFailureShouldFailClosed() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.error(new RuntimeException("DB down")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(RuntimeException.class)
                .verify();

        verify(credentialIssuedLogger).logFailed(eq(CONFIG_ID), any());
        verify(credentialIssuedLogger, never()).logIssued(any());
        verify(statusListWorkflow).releaseEntry(anyString(), anyString());
    }

    @Test
    void auditDeliveryShouldIncludeDeliveryResultsTenantAndNoRecipientEmail() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectNextCount(1)
                .verifyComplete();

        ArgumentCaptor<DeliveryTrace> captor = ArgumentCaptor.forClass(DeliveryTrace.class);
        verify(auditService).auditDelivery(captor.capture());
        DeliveryTrace trace = captor.getValue();
        assertEquals(TENANT_ID, trace.tenantId());
        assertEquals("p", trace.processId());
        assertFalse(trace.hasFailure());
        assertTrue(trace.results().stream().anyMatch(r ->
                "direct".equals(r.mode()) && r.status() == DeliveryResult.DeliveryOutcome.DELIVERED));
        assertFalse(trace.toString().contains(EMAIL), "delivery trace must not leak recipient email");
    }

    @Test
    void auditDeliveryShouldEmitFailedTraceOnSignerError() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.error(new RuntimeException("QTSP down")));
        when(statusListWorkflow.releaseEntry(anyString(), anyString())).thenReturn(Mono.empty());
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectError(RuntimeException.class)
                .verify();

        ArgumentCaptor<DeliveryTrace> captor = ArgumentCaptor.forClass(DeliveryTrace.class);
        verify(auditService).auditDelivery(captor.capture());
        DeliveryTrace trace = captor.getValue();
        assertEquals(TENANT_ID, trace.tenantId());
        assertTrue(trace.hasFailure());
        assertTrue(trace.results().stream().anyMatch(r ->
                r.status() == DeliveryResult.DeliveryOutcome.FAILED && "indeterminate_result".equals(r.error())));
    }

    @Test
    void issueCredentialShouldFailClosedWhenTenantIsNotResolved() {
        // Given (AC-05/ES-02): no tenant in the Reactor context, unlike every other test in this class
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);

        // When / Then
        StepVerifier.create(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL))
                .expectError(TenantNotResolvedException.class)
                .verify();

        // Nothing that runs after tenant resolution (deferred via Mono.defer) ever executed, and
        // no trace was emitted against a default tenant. (credentialProfileRegistry is excluded:
        // validateRequest(...) is evaluated eagerly as a plain method argument before the reactive
        // chain subscribes, so it always runs regardless of the tenant guard's outcome -- a
        // pre-existing trait of this method, unrelated to fail-closed behavior.)
        verifyNoInteractions(auditService, payloadSchemaValidator,
                powerAuthorizationService, genericCredentialBuilder, credentialSignerWorkflow,
                issuanceService, searchIdentifierIndexer, credentialOfferService);
    }

    @Test
    void auditDeliveryShouldContainOnlyWalletModeForWalletOnlyDelivery() {
        // Given (EC-01): wallet-only delivery must not fabricate a direct entry
        JsonNode payload = new ObjectMapper().createObjectNode();
        UUID issuanceId = UUID.randomUUID();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token-123").build();
        CredentialOfferResult offerResult = new CredentialOfferResult("openid-credential-offer://offer-uri", null);

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                issuanceId.toString(), CONFIG_ID, AUTHORIZATION_CODE,
                EMAIL, "email", "refresh-token-123", BASE_URL))
                .thenReturn(Mono.just(offerResult));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectNextCount(1)
                .verifyComplete();

        ArgumentCaptor<DeliveryTrace> captor = ArgumentCaptor.forClass(DeliveryTrace.class);
        verify(auditService).auditDelivery(captor.capture());
        DeliveryTrace trace = captor.getValue();
        assertEquals(1, trace.results().size());
        assertEquals("email", trace.results().iterator().next().mode());
        assertFalse(trace.hasFailure());
    }

    @Test
    void issueCredentialShouldCompleteSuccessfullyEvenWhenAuditChannelThrows() {
        // Given (ES-03/ES-04): the credential is already delivered before the audit call is made
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(CONFIG_ID, payload, "direct", EMAIL, null);
        CredentialProfile profile = profileWithoutCnf();
        CredentialBuildResult buildResult = buildResult(Instant.now().minusSeconds(100));
        Issuance savedIssuance = Issuance.builder().issuanceId(UUID.randomUUID()).build();

        when(credentialProfileRegistry.getByConfigurationId(CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null)).thenReturn(Mono.just(buildResult));
        when(genericCredentialBuilder.bindIssuer(eq(profile), anyString(), anyString(), eq(EMAIL)))
                .thenReturn(Mono.just("enriched-data-set"));
        when(statusListWorkflow.allocateEntry(any(), any(), anyString(), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(statusListEntry()));
        when(genericCredentialBuilder.injectCredentialStatus(anyString(), any(), anyString()))
                .thenReturn("enriched-with-status");
        when(credentialSignerWorkflow.signCredential(eq(BEARER_TOKEN), anyString(), anyString(), anyString(), isNull(), anyString(), anyString()))
                .thenReturn(Mono.just("signed-jwt"));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));
        doThrow(new RuntimeException("AUDIT channel down")).when(auditService).auditDelivery(any());

        // Then: a broken audit channel must not surface as a failure of the response the operator receives.
        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertEquals("signed-jwt", response.signedCredential()))
                .verifyComplete();
    }

    // --- Helpers ---

    private DeliveryResult deliveryResultFor(IssuanceResponse response, String mode) {
        assertNotNull(response.deliveryResults());
        return response.deliveryResults().stream()
                .filter(r -> mode.equals(r.mode()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("No delivery result for mode " + mode));
    }

    private CredentialProfile profileWithoutCnf() {
        return CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(false)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
    }

    private CredentialProfile profileWithCnf() {
        return CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(true)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
    }


    /**
     * EUD-406 AC-03 and EC-02 (EUD-254 step 12). With email or ui the attestation is bound to the key the
     * wallet proves when it redeems the offer, so a request holder key is refused whatever the type --
     * bound, unbound or the machine one -- with a 400 naming the mode, before anything is created.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
            "email, BOUND", "ui, BOUND", "email, UNBOUND", "ui, UNBOUND", "email, MACHINE", "ui, MACHINE"})
    void walletDeliveryWithHolderKeyShouldFailWith400AndCreateNothing(String mode, String type) {
        CredentialProfile profile = switch (type) {
            case "BOUND" -> profileBound();
            case "UNBOUND" -> profileWithoutCnf();
            default -> profileExempt();
        };
        String configId = profile.credentialConfigurationId();
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(configId, payload, mode, EMAIL, null, holderKeyJwk());

        when(credentialProfileRegistry.getByConfigurationId(configId)).thenReturn(profile);
        when(payloadSchemaValidator.validate(configId, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .expectErrorMatches(e -> e instanceof InvalidHolderKeyException
                        && e.getMessage().contains(mode + " delivery mode"))
                .verify();

        AuditEntry refused = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.DENIED, refused.result());
        assertEquals("InvalidRequestData", refused.reason());
        verifyNoInteractions(issuanceService, searchIdentifierIndexer, credentialOfferService,
                credentialSignerWorkflow, statusListWorkflow);
    }

    /**
     * EUD-406 AD-9: the machine type is offered by email without a holder key, the wallet's key proof
     * being what binds it at redemption, so no cnf is stored on the issuance.
     */
    @Test
    void walletOnlyDeliveryOfMachineTypeWithoutHolderKeyShouldStoreNoHolderCnf() {
        JsonNode payload = new ObjectMapper().createObjectNode();
        IssuanceRequest request = new IssuanceRequest(EXEMPT_CONFIG_ID, payload, "email", EMAIL, null);
        CredentialProfile profile = profileExempt();
        UUID issuanceId = UUID.randomUUID();
        Issuance savedIssuance = Issuance.builder()
                .issuanceId(issuanceId).credentialOfferRefreshToken("refresh-token-123").build();
        CredentialOfferResult offerResult = new CredentialOfferResult("openid-credential-offer://offer-uri", null);

        when(credentialProfileRegistry.getByConfigurationId(EXEMPT_CONFIG_ID)).thenReturn(profile);
        when(payloadSchemaValidator.validate(EXEMPT_CONFIG_ID, payload)).thenReturn(Mono.empty());
        when(powerAuthorizationService.authorizeIssuance(any(), any(), any(), any(), any())).thenReturn(Mono.just(ISSUANCE_AUTHORIZATION));
        when(genericCredentialBuilder.buildCredential(profile, payload, null, null))
                .thenReturn(Mono.just(buildResult(Instant.now().minusSeconds(100))));
        when(searchIdentifierIndexer.saveWithFingerprints(any(Issuance.class))).thenReturn(Mono.just(savedIssuance));
        when(credentialOfferService.createAndDeliverCredentialOffer(
                eq(issuanceId.toString()), eq(EXEMPT_CONFIG_ID), anyString(),
                eq(EMAIL), eq("email"), anyString(), eq(BASE_URL)))
                .thenReturn(Mono.just(offerResult));
        when(issuanceMetrics.startTimer()).thenReturn(Timer.start(new SimpleMeterRegistry()));

        StepVerifier.create(withTenant(workflow.issueCredential("p", request, BEARER_TOKEN, BASE_URL)))
                .assertNext(response -> assertNotNull(response.credentialOfferUri()))
                .verifyComplete();

        ArgumentCaptor<Issuance> issuanceCaptor = ArgumentCaptor.forClass(Issuance.class);
        verify(searchIdentifierIndexer).saveWithFingerprints(issuanceCaptor.capture());
        assertNull(issuanceCaptor.getValue().getHolderCnf());
        verifyNoInteractions(credentialSignerWorkflow);
    }

    /** A type that declares holder binding the OID4VCI way: proof types and binding methods together. */
    private CredentialProfile profileBound() {
        return CredentialProfile.builder()
                .credentialConfigurationId(CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(true)
                .cryptographicBindingMethodsSupported(Set.of("did:key"))
                .proofTypesSupported(Map.of("jwt", CredentialProfile.ProofTypeConfig.builder()
                        .proofSigningAlgValuesSupported(Set.of("ES256"))
                        .build()))
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialEmployee"))
                        .build())
                .build();
    }

    private CredentialProfile profileExempt() {
        return CredentialProfile.builder()
                .credentialConfigurationId(EXEMPT_CONFIG_ID)
                .format("jwt_vc_json")
                .cnfRequired(true)
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", "LEARCredentialMachine"))
                        .build())
                .build();
    }

    // A real P-256 public point: Nimbus (EUD-168 F1) validates x/y are actually on the declared
    // curve, so an arbitrary placeholder string is not a valid fixture here.
    // The holder_key of the request is the public JWK itself, with no envelope (EUD-254, AD-7).
    private JsonNode holderKeyJwk() {
        return new ObjectMapper().createObjectNode().put("kty", "EC").put("crv", "P-256")
                .put("x", "jIoYu_tVQYeSX_WAXLz219rFkqGV6c4FTb4_cQdOaQg")
                .put("y", "BBkUW2sUZX2kW7keQ-qZV3PCKCLOZesPpszoNGciDL4");
    }

    private CredentialBuildResult buildResult(Instant validFrom) {
        return new CredentialBuildResult(
                "{\"credential\":\"data\"}",
                "did:key:subject",
                Timestamp.from(validFrom),
                Timestamp.from(validFrom.plusSeconds(86400 * 365)));
    }

    private StatusListEntry statusListEntry() {
        return StatusListEntry.builder()
                .id("https://status-list/1#42")
                .type("BitstringStatusListEntry")
                .statusPurpose(StatusPurpose.REVOCATION)
                .statusListIndex("42")
                .statusListCredential("https://status-list/1")
                .build();
    }
}
