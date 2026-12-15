package es.in2.issuer.backend.shared.domain.policy.service.impl;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import es.in2.issuer.backend.shared.domain.exception.IssuanceNotFoundException;
import es.in2.issuer.backend.shared.domain.exception.LearIssuancePolicyException;
import es.in2.issuer.backend.shared.domain.exception.LearIssuancePolicyException.Reason;
import es.in2.issuer.backend.shared.domain.exception.PayloadValidationException;
import es.in2.issuer.backend.shared.domain.exception.TenantMismatchException;
import es.in2.issuer.backend.shared.domain.model.dto.credential.lear.Power;
import es.in2.issuer.backend.shared.domain.model.port.CallerProvider;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationDecision;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationMatrix.Scope;
import es.in2.issuer.backend.shared.domain.policy.Caller;
import es.in2.issuer.backend.shared.domain.policy.IssuanceAuthorization;
import es.in2.issuer.backend.shared.domain.policy.RecognizedCaller;
import es.in2.issuer.backend.shared.domain.service.AuditService;
import es.in2.issuer.backend.shared.domain.service.TenantRegistryService;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEventType;
import es.in2.issuer.backend.shared.domain.model.audit.AuditResult;
import es.in2.issuer.backend.shared.domain.spi.RecordingAuditTrail;
import es.in2.issuer.backend.shared.infrastructure.config.FileAuthorizationMatrixProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;
import java.util.stream.Stream;
import java.util.Map;

import static es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService.ARCHIVE;
import static es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService.CHANGE_CATALOG;
import static es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService.QUERY;
import static es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService.QUERY_FROM_SYSTEM;
import static es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService.REVOKE;
import static es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService.WITHDRAW;
import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;
import static es.in2.issuer.backend.support.TenantRegistryStubs.powerDomainIsTenantName;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * EUD-272 / EUD-253: every action decided by the caller's powers and the organization stored with
 * the resource, with the bundled matrix. Each action has a negative case without the power and one
 * from another tenant (tech-debt.md, "Para el diseño y las pruebas" 3).
 */
class PowerAuthorizationServiceImplTest {

    private static final String TENANT = "sandbox";
    private static final String OTHER_TENANT = "kpmg";
    private static final String ORG = "VATES-SUR";
    private static final String OTHER_ORG = "VATES-NORTE";
    private static final String LABEL_TYPE = "gx:LabelCredential";
    private static final String EMPLOYEE_TYPE = "learcredential.employee.w3c.4";

    private static final Power PLATFORM_ADMIN = power("organization", "EUDISTACK", "System", "Administration");
    private static final Power TENANT_ADMIN = power("organization", TENANT, "Onboarding", "Execute");
    private static final Power ORG_ADMIN = power("domain", TENANT, "Onboarding", "Execute");
    private static final Power CERTIFY = power("domain", TENANT, "Certification", "Attest");

    private final ObjectMapper objectMapper = new ObjectMapper();
    private CallerProvider callerProvider;
    private AuditService auditService;
    private final RecordingAuditTrail auditTrail = new RecordingAuditTrail();
    private TenantRegistryService tenantRegistryService;
    private PowerAuthorizationServiceImpl service;

    @BeforeEach
    void setUp() {
        callerProvider = mock(CallerProvider.class);
        auditService = mock(AuditService.class);
        tenantRegistryService = powerDomainIsTenantName(mock(TenantRegistryService.class));
        service = new PowerAuthorizationServiceImpl(new FileAuthorizationMatrixProvider("", mock(AuditService.class)),
                callerProvider, auditService, auditTrail, objectMapper, tenantRegistryService);
    }

    // --- helpers ---

    private static Power power(String type, String domain, String function, String action) {
        return new Power(List.of(action), domain, function, type);
    }

    private static String attestationOf(String org) {
        return "urn:uuid:attestation-" + org;
    }

    private static Caller caller(String org, String tokenTenant, Power... powers) {
        return new Caller(org, List.of(powers), tokenTenant, "learcredential.machine.w3c.3", "jti-" + org, attestationOf(org));
    }

    private <T> Mono<T> inTenant(Mono<T> mono, String tenant) {
        return mono.contextWrite(ctx -> ctx.put(TENANT_DOMAIN_CONTEXT_KEY, tenant));
    }

    private Mono<AuthorizationDecision> decide(String action, Caller caller, String resourceOrg) {
        return inTenant(service.authorize(action, caller, resourceOrg, "issuance-1"), TENANT);
    }

    private Mono<IssuanceAuthorization> issue(Caller caller, String credentialType, String organization, JsonNode payload) {
        return issueIn(TENANT, caller, credentialType, organization, payload);
    }

    private Mono<IssuanceAuthorization> issueIn(String tenant, Caller caller, String credentialType, String organization,
                                                JsonNode payload) {
        when(callerProvider.current()).thenReturn(Mono.just(caller));
        return inTenant(service.authorizeIssuance("process-1", "config-id", credentialType, organization, payload), tenant);
    }

    private JsonNode payloadGranting(Power... powers) {
        ObjectNode payload = objectMapper.createObjectNode();
        payload.putObject("mandator").put("organizationIdentifier", OTHER_ORG);
        ArrayNode array = payload.putArray("power");
        for (Power p : powers) {
            array.add(objectMapper.valueToTree(p));
        }
        return payload;
    }

    private static void expectReason(Mono<?> mono, Reason reason) {
        StepVerifier.create(mono)
                .expectErrorSatisfies(e -> assertThat(e)
                        .isInstanceOf(LearIssuancePolicyException.class)
                        .extracting(ex -> ((LearIssuancePolicyException) ex).getReason())
                        .isEqualTo(reason))
                .verify();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> lastDenyDetails(String expectedReason) {
        ArgumentCaptor<Map<String, Object>> details = ArgumentCaptor.forClass(Map.class);
        verify(auditService, atLeastOnce()).auditFailure(eq("authorization.deny"), any(), eq(expectedReason), details.capture());
        return details.getValue();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> lastPermitDetails() {
        ArgumentCaptor<Map<String, Object>> details = ArgumentCaptor.forClass(Map.class);
        verify(auditService, atLeastOnce()).auditSuccess(eq("authorization.permit"), any(), eq("action"), any(), details.capture());
        return details.getValue();
    }

    // --- recognition (FR-03, §2) ---

    @Nested
    class Recognition {

        private String userType(Caller caller) {
            return inTenant(service.recognize(caller), TENANT).map(RecognizedCaller::userType).block();
        }

        @Test
        void PowerAuthorizationService_recognize_recognizesEachUserTypeByItsPowerAlone() {
            assertThat(userType(caller(ORG, TENANT, PLATFORM_ADMIN))).isEqualTo(RecognizedCaller.PLATFORM_ADMIN);
            assertThat(userType(caller(ORG, TENANT, TENANT_ADMIN))).isEqualTo(RecognizedCaller.TENANT_ADMIN);
            assertThat(userType(caller(ORG, TENANT, ORG_ADMIN))).isEqualTo(RecognizedCaller.ORGANIZATION_ADMIN);
            assertThat(userType(caller(ORG, TENANT, CERTIFY))).isEqualTo(RecognizedCaller.USER);
            assertThat(userType(caller(ORG, TENANT))).isEqualTo(RecognizedCaller.USER);
        }

        @Test
        void PowerAuthorizationService_recognize_platformAdminActsAsTenantAdminAndIsASecurityActor() {
            StepVerifier.create(inTenant(service.recognize(caller(ORG, TENANT, PLATFORM_ADMIN)), TENANT))
                    .assertNext(r -> {
                        assertThat(r.actsAs()).isEqualTo(RecognizedCaller.TENANT_ADMIN);
                        assertThat(r.securityAction()).isTrue();
                        assertThat(r.readOnly()).isFalse();
                    })
                    .verifyComplete();
        }

        @Test
        void PowerAuthorizationService_recognize_comparesThePowerTypeInLowercaseOnly() {
            assertThat(userType(caller(ORG, TENANT, power("Domain", TENANT, "Onboarding", "Execute"))))
                    .isEqualTo(RecognizedCaller.USER);
            assertThat(userType(caller(ORG, TENANT, power("Organization", TENANT, "Onboarding", "Execute"))))
                    .isEqualTo(RecognizedCaller.USER);
        }

        /** FR-02 also for the role-only callers (GET /me, catalog): S3 of the EUD-272 security review. */
        @Test
        void PowerAuthorizationService_recognize_deniesATokenOfAnotherTenantAndTracesIt() {
            // Given: a platform administrator whose token was issued for the platform tenant
            Caller platformToken = caller(ORG, "platform", PLATFORM_ADMIN);

            // When / Then: it cannot be recognized in sandbox, where it would not be read-only
            StepVerifier.create(inTenant(service.recognize(platformToken), TENANT))
                    .expectError(TenantMismatchException.class)
                    .verify();
            assertThat(lastDenyDetails("tenant_mismatch")).containsEntry("tenant", TENANT);
        }

        @Test
        void PowerAuthorizationService_recognize_withoutTenantHeaderFailsClosed() {
            StepVerifier.create(service.recognize(caller(ORG, TENANT, TENANT_ADMIN)))
                    .expectError(TenantMismatchException.class)
                    .verify();
        }
    }

    // --- R1, E7, R2: revoke, withdraw and archive -- the same rule on a stored resource ---

    @Nested
    class ResourceActions {

        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_organizationAdminActsOnItsOwnOrganization(String action) {
            StepVerifier.create(decide(action, caller(ORG, TENANT, ORG_ADMIN), ORG)).expectNextCount(1).verifyComplete();
        }

        /** AC-02 / Jira AC: another organization → issuance_not_found (existence not disclosed) + trace. */
        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_organizationAdminOnAnotherOrganizationFailsAsNotFound(String action) {
            // When / Then
            StepVerifier.create(decide(action, caller(ORG, TENANT, ORG_ADMIN), OTHER_ORG))
                    .expectErrorSatisfies(error -> assertThat(error)
                            .isInstanceOf(IssuanceNotFoundException.class)
                            // the same detail as an id that does not exist, so it does not reveal the process exists
                            .hasMessage("No issuance found for the given id"))
                    .verify();

            // Then: the trace keeps the real reason
            assertThat(lastDenyDetails("resource_out_of_scope")).containsEntry("action", action)
                    .containsEntry("userType", RecognizedCaller.ORGANIZATION_ADMIN)
                    .containsEntry("resourceOrganization", OTHER_ORG)
                    .containsEntry("callerOrganization", ORG);
        }

        /** A process stored without an organization (before EUD-272) is passed as "", never matched by an organization. */
        @Test
        void PowerAuthorizationService_authorize_organizationAdminOnAProcessWithoutOrganizationFailsAsNotFound() {
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, ORG_ADMIN), ""))
                    .expectError(IssuanceNotFoundException.class)
                    .verify();
        }

        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_tenantAdminActsOnAnyOrganizationOfTheTenant(String action) {
            StepVerifier.create(decide(action, caller(ORG, TENANT, TENANT_ADMIN), OTHER_ORG))
                    .assertNext(d -> assertThat(d.scope()).isEqualTo(Scope.ANY_ORGANIZATION))
                    .verifyComplete();
        }

        /** AC-10. */
        @Test
        void PowerAuthorizationService_authorize_platformAdminInsideATenantIsPermittedAsItsAdministratorWithSecurityTrace() {
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, PLATFORM_ADMIN), OTHER_ORG)).expectNextCount(1).verifyComplete();

            assertThat(lastPermitDetails()).containsEntry("securityAction", true)
                    .containsEntry("actsAs", RecognizedCaller.TENANT_ADMIN);
        }

        /** AC-11: every action that writes is denied from the platform tenant, and traced. */
        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_platformAdminFromThePlatformTenantCannotWrite(String action) {
            // Given
            Caller platformAdmin = caller(ORG, "platform", PLATFORM_ADMIN);

            // When / Then
            expectReason(inTenant(service.authorize(action, platformAdmin, OTHER_ORG, "issuance-1"), "platform"),
                    Reason.PLATFORM_TENANT_READ_ONLY);
            assertThat(lastDenyDetails(Reason.PLATFORM_TENANT_READ_ONLY.getCode())).containsEntry("action", action);
        }

        /** AC-07, W3: a user without powers. */
        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_userWithoutPowersIsDenied(String action) {
            expectReason(decide(action, caller(ORG, TENANT), ORG), Reason.OPERATOR_LACKS_ONBOARDING);
        }

        /** AC-05. */
        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_thePowerOfAnotherTenantIsDenied(String action) {
            expectReason(decide(action, caller(ORG, TENANT, power("domain", OTHER_TENANT, "Onboarding", "Execute")), ORG),
                    Reason.OPERATOR_LACKS_ONBOARDING);
        }

        /** AC-04, FR-02: also for the platform administrator. */
        @ParameterizedTest
        @ValueSource(strings = {REVOKE, WITHDRAW, ARCHIVE})
        void PowerAuthorizationService_authorize_aTokenOfAnotherTenantIsDeniedEvenForThePlatformAdmin(String action) {
            StepVerifier.create(decide(action, caller(ORG, OTHER_TENANT, ORG_ADMIN), ORG))
                    .expectError(TenantMismatchException.class).verify();
            StepVerifier.create(decide(action, caller(ORG, "platform", PLATFORM_ADMIN), ORG))
                    .expectError(TenantMismatchException.class).verify();
            lastDenyDetails("tenant_mismatch");
        }

        @Test
        void PowerAuthorizationService_authorize_withoutTenantHeaderFailsClosed() {
            StepVerifier.create(service.authorize(REVOKE, caller(ORG, TENANT, TENANT_ADMIN), ORG, "issuance-1"))
                    .expectError(TenantMismatchException.class).verify();
        }

        /** AC-08: a system and a person with the same powers get the same decision. */
        @Test
        void PowerAuthorizationService_authorize_personAndSystemWithTheSamePowersGetTheSameDecision() {
            // Given
            Caller system = new Caller(ORG, List.of(ORG_ADMIN), TENANT, "learcredential.machine.w3c.3", "j");
            Caller person = new Caller(ORG, List.of(ORG_ADMIN), TENANT, "learcredential.employee.w3c.4", "j");

            // When / Then
            StepVerifier.create(decide(REVOKE, system, OTHER_ORG)).expectError(IssuanceNotFoundException.class).verify();
            StepVerifier.create(decide(REVOKE, person, OTHER_ORG)).expectError(IssuanceNotFoundException.class).verify();
            StepVerifier.create(decide(REVOKE, system, ORG)).expectNextCount(1).verifyComplete();
            StepVerifier.create(decide(REVOKE, person, ORG)).expectNextCount(1).verifyComplete();
        }
    }

    // --- C1/C2: list, search and detail ---

    @Nested
    class Query {

        @Test
        void PowerAuthorizationService_authorize_organizationAdminSeesItsOrganizationAndTenantAdminTheWholeTenant() {
            StepVerifier.create(inTenant(service.authorize(QUERY, caller(ORG, TENANT, ORG_ADMIN), null, null), TENANT))
                    .assertNext(d -> assertThat(d.anyOrganization()).isFalse())
                    .verifyComplete();
            StepVerifier.create(inTenant(service.authorize(QUERY, caller(ORG, TENANT, TENANT_ADMIN), null, null), TENANT))
                    .assertNext(d -> assertThat(d.anyOrganization()).isTrue())
                    .verifyComplete();
        }

        /** W2: the detail of another organization's attestation is a denial in the trace, not a permit. */
        @Test
        void PowerAuthorizationService_authorize_detailOfAnotherOrganizationIsTracedAsOutOfScope() {
            StepVerifier.create(decide(QUERY, caller(ORG, TENANT, ORG_ADMIN), OTHER_ORG))
                    .expectError(IssuanceNotFoundException.class).verify();

            lastDenyDetails("resource_out_of_scope");
            verify(auditService, never()).auditSuccess(eq("authorization.permit"), any(), any(), any(), any());
        }

        @Test
        void PowerAuthorizationService_authorize_platformAdminFromThePlatformTenantCanRead() {
            StepVerifier.create(inTenant(service.authorize(QUERY, caller(ORG, "platform", PLATFORM_ADMIN), null, null), "platform"))
                    .assertNext(d -> assertThat(d.caller().readOnly()).isTrue())
                    .verifyComplete();
        }

        @ParameterizedTest
        @ValueSource(strings = {QUERY, QUERY_FROM_SYSTEM})
        void PowerAuthorizationService_authorize_withoutPowerIsDenied(String action) {
            expectReason(inTenant(service.authorize(action, caller(ORG, TENANT, CERTIFY), null, null), TENANT),
                    Reason.OPERATOR_LACKS_ONBOARDING);
        }

        /** AC-05: an Onboarding · Execute power whose domain is another tenant gives nothing here. */
        @ParameterizedTest
        @ValueSource(strings = {QUERY, QUERY_FROM_SYSTEM})
        void PowerAuthorizationService_authorize_thePowerOfAnotherTenantIsDenied(String action) {
            Caller foreign = caller(ORG, TENANT, power("organization", OTHER_TENANT, "Onboarding", "Execute"),
                    power("domain", OTHER_TENANT, "Onboarding", "Execute"));
            expectReason(inTenant(service.authorize(action, foreign, null, null), TENANT),
                    Reason.OPERATOR_LACKS_ONBOARDING);
        }

        @Test
        void PowerAuthorizationService_authorize_aTokenOfAnotherTenantCannotQuery() {
            StepVerifier.create(inTenant(service.authorize(QUERY, caller(ORG, OTHER_TENANT, TENANT_ADMIN), null, null), TENANT))
                    .expectError(TenantMismatchException.class).verify();
        }

        /** C2 for a system (machine attestation), C1 for a person: same powers, same scope (AC-08). */
        @ParameterizedTest
        @CsvSource({"learcredential.machine.w3c.3, C2", "learcredential.machine.sd.1, C2", "LEARCredentialMachine, C2",
                "learcredential.employee.sd.1, C1", "LEARCredentialEmployee, C1"})
        void PowerAuthorizationService_authorizeQuery_aSystemIsDecidedAsC2AndAPersonAsC1(String credentialType, String action) {
            // Given
            when(callerProvider.current()).thenReturn(Mono.just(new Caller(ORG, List.of(ORG_ADMIN), TENANT, credentialType, "j")));

            // When / Then
            StepVerifier.create(inTenant(service.authorizeQuery(null, null), TENANT))
                    .assertNext(d -> {
                        assertThat(d.actionId()).isEqualTo(action);
                        assertThat(d.anyOrganization()).isFalse();
                    })
                    .verifyComplete();
        }

        @Test
        void PowerAuthorizationService_authorize_unknownActionIsDeniedByDefault() {
            expectReason(inTenant(service.authorize("Z9", caller(ORG, TENANT, TENANT_ADMIN), null, null), TENANT),
                    Reason.AUTHORIZATION_RULE_MISSING);
        }
    }

    // --- Task criterion: every action has a negative test without its power and one with another tenant ---

    /** Action, holder of its power, a caller of the tenant without it, type, organization, granted powers. */
    static Stream<Arguments> issuanceActions() {
        return Stream.of(
                Arguments.of("E1", List.of(ORG_ADMIN), List.<Power>of(), EMPLOYEE_TYPE, null, List.<Power>of()),
                Arguments.of("E2", List.of(TENANT_ADMIN), List.of(ORG_ADMIN), EMPLOYEE_TYPE, OTHER_ORG, List.<Power>of()),
                Arguments.of("E3", List.of(TENANT_ADMIN), List.of(ORG_ADMIN), EMPLOYEE_TYPE, null, List.of(ORG_ADMIN)),
                Arguments.of("E4", List.of(PLATFORM_ADMIN), List.of(TENANT_ADMIN), EMPLOYEE_TYPE, null, List.of(TENANT_ADMIN)),
                Arguments.of("E5", List.of(TENANT_ADMIN), List.of(ORG_ADMIN), EMPLOYEE_TYPE, null, List.of(CERTIFY)),
                Arguments.of("E6", List.of(CERTIFY), List.of(TENANT_ADMIN), LABEL_TYPE, null, List.<Power>of()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("issuanceActions")
    void PowerAuthorizationService_authorizeIssuance_eachActionIsPermittedWithItsPowerOnlyAndOnlyInItsTenant(
            String action, List<Power> holder, List<Power> withoutIt, String type, String organization, List<Power> granted) {
        JsonNode payload = payloadGranting(granted.toArray(Power[]::new));

        // With its power, in its tenant: permitted, and the action is part of the decision
        StepVerifier.create(issue(caller(ORG, TENANT, holder.toArray(Power[]::new)), type, organization, payload))
                .assertNext(a -> assertThat(a.actionIds()).contains(action))
                .verifyComplete();

        // Negative 1 -- without the power: denied
        StepVerifier.create(issue(caller(ORG, TENANT, withoutIt.toArray(Power[]::new)), type, organization, payload))
                .expectError(LearIssuancePolicyException.class).verify();

        // Negative 2 -- another tenant: the same powers in a token of another tenant are denied...
        StepVerifier.create(issue(caller(ORG, OTHER_TENANT, holder.toArray(Power[]::new)), type, organization, payload))
                .expectError(TenantMismatchException.class).verify();

        // ...and so is the power itself when its domain is another tenant (for E4, System · Administration
        // of a domain that is not the platform's recognizes no administrator)
        Power[] foreign = holder.stream()
                .map(p -> power(p.type(), OTHER_TENANT, p.function(), actionOf(p)))
                .toArray(Power[]::new);
        StepVerifier.create(issue(caller(ORG, TENANT, foreign), type, organization, payload))
                .expectError(LearIssuancePolicyException.class).verify();
    }

    private static String actionOf(Power p) {
        return String.valueOf(p.action() instanceof List<?> list && !list.isEmpty() ? list.get(0) : p.action());
    }

    // --- E1..E6, E9: issuance ---

    @Nested
    class Issuance {

        /** AC-01, AC-16, points 9/14: the organization is the caller's, whatever the content, for every type. */
        @ParameterizedTest
        @ValueSource(strings = {EMPLOYEE_TYPE, "doctorid.sd.1", "learcredential.machine.w3c.3"})
        void PowerAuthorizationService_authorizeIssuance_organizationAdminIssuesForItsOrganizationWhateverTheContent(String type) {
            // Given: a payload whose mandator is another organization
            JsonNode payload = payloadGranting();

            // When / Then
            StepVerifier.create(issue(caller(ORG, TENANT, ORG_ADMIN), type, null, payload))
                    .assertNext(a -> assertThat(a.organizationIdentifier()).isEqualTo(ORG))
                    .verifyComplete();
            assertThat(lastPermitDetails()).containsEntry("processId", "process-1")
                    .containsEntry("organization", ORG)
                    .containsEntry("callerAttestationId", attestationOf(ORG));
        }

        /** AC-06: only a tenant administrator issues for another organization (E2). */
        @Test
        void PowerAuthorizationService_authorizeIssuance_organizationAdminCannotIssueForAnotherOrganization() {
            expectReason(issue(caller(ORG, TENANT, ORG_ADMIN), EMPLOYEE_TYPE, OTHER_ORG, payloadGranting()),
                    Reason.ON_BEHALF_REQUIRES_TENANT_ADMIN);
        }

        /** AC-03, AC-17. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_tenantAdminIssuesForItsOwnOrForTheOrganizationItIndicates() {
            StepVerifier.create(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null, payloadGranting()))
                    .assertNext(a -> assertThat(a.organizationIdentifier()).isEqualTo(ORG))
                    .verifyComplete();
            StepVerifier.create(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, OTHER_ORG, payloadGranting()))
                    .assertNext(a -> assertThat(a.organizationIdentifier()).isEqualTo(OTHER_ORG))
                    .verifyComplete();
        }

        /** AC-09 / E4: the power of tenant administrator is only granted by the platform administrator. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_tenantAdminPowerIsOnlyGrantedByThePlatformAdmin() {
            expectReason(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null, payloadGranting(TENANT_ADMIN)),
                    Reason.TENANT_ADMIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
            StepVerifier.create(issue(caller(ORG, TENANT, PLATFORM_ADMIN), EMPLOYEE_TYPE, null, payloadGranting(TENANT_ADMIN)))
                    .expectNextCount(1).verifyComplete();
        }

        /** E3, E5: administering an organization and certifying are granted by the tenant administrator. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_organizationAndCertificationPowersAreGrantedByTheTenantAdmin() {
            StepVerifier.create(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null, payloadGranting(ORG_ADMIN, CERTIFY)))
                    .expectNextCount(1).verifyComplete();
            expectReason(issue(caller(ORG, TENANT, ORG_ADMIN), EMPLOYEE_TYPE, null, payloadGranting(ORG_ADMIN)),
                    Reason.ONBOARDING_DELEGATION_REQUIRES_TENANT_ADMIN);
            expectReason(issue(caller(ORG, TENANT, ORG_ADMIN), EMPLOYEE_TYPE, null, payloadGranting(CERTIFY)),
                    Reason.CERTIFICATION_DELEGATION_REQUIRES_TENANT_ADMIN);
        }

        @Test
        void PowerAuthorizationService_authorizeIssuance_aPowerTypeInAnotherCaseDoesNotSkipTheGrantRule() {
            expectReason(issue(caller(ORG, TENANT, ORG_ADMIN), EMPLOYEE_TYPE, null,
                            payloadGranting(power("Domain", TENANT, "Onboarding", "Execute"))),
                    Reason.ONBOARDING_DELEGATION_REQUIRES_TENANT_ADMIN);
        }

        /**
         * Jackson resolves each field on its own, the last key wins: with keys crossed between fields, the
         * power a consumer reads ({@code organization · sandbox · Onboarding · Execute}) is neither the plain
         * reading nor the alias one, so it must not get as far as being decided.
         */
        @ParameterizedTest
        @ValueSource(strings = {
                "{\"type\":\"zzz\",\"tmf_type\":\"organization\",\"tmf_function\":\"zzz\",\"function\":\"Onboarding\",\"domain\":\"sandbox\",\"action\":[\"Execute\"]}",
                "{\"type\":\"organization\",\"domain\":\"sandbox\",\"function\":\"Onboarding\",\"tmf_function\":\"Nope\",\"action\":[\"Execute\"]}",
                "{\"type\":\"organization\",\"domain\":\"sandbox\",\"function\":\"Onboarding\",\"tmf_function\":null,\"action\":[\"Execute\"]}"
        })
        void PowerAuthorizationService_authorizeIssuance_aPowerWhoseFieldAndAliasDifferIsRejected(String power) throws Exception {
            // Given
            ObjectNode payload = objectMapper.createObjectNode();
            payload.putArray("power").add(objectMapper.readTree(power));

            // When / Then
            StepVerifier.create(issue(caller(ORG, TENANT, ORG_ADMIN), EMPLOYEE_TYPE, null, payload))
                    .expectError(PayloadValidationException.class)
                    .verify();
            assertThat(lastDenyDetails(PowerAuthorizationServiceImpl.POWER_ALIAS_CONFLICT)).containsEntry("tenant", TENANT);
        }

        /** Only the alias, or the same value in both keys: one reading, which needs its grant rule like any other. */
        @ParameterizedTest
        @ValueSource(strings = {
                "{\"type\":\"organization\",\"domain\":\"sandbox\",\"tmf_function\":\"Onboarding\",\"action\":[\"Execute\"]}",
                "{\"type\":\"organization\",\"tmf_type\":\"organization\",\"domain\":\"sandbox\",\"function\":\"Onboarding\",\"action\":[\"Execute\"]}"
        })
        void PowerAuthorizationService_authorizeIssuance_aPowerUnderItsTmfAliasStillNeedsItsGrantRule(String power) throws Exception {
            // Given: an organization administrator granting the tenant administrator power
            ObjectNode payload = objectMapper.createObjectNode();
            payload.putArray("power").add(objectMapper.readTree(power));

            // When / Then
            expectReason(issue(caller(ORG, TENANT, ORG_ADMIN), EMPLOYEE_TYPE, null, payload),
                    Reason.TENANT_ADMIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
        }

        /** E9: a power never leaves its domain -- not even the platform administrator's. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_grantingAPowerOutsideTheTenantIsOnlyForThePlatformAdmin() {
            expectReason(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null, payloadGranting(PLATFORM_ADMIN)),
                    Reason.FOREIGN_DOMAIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
            expectReason(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null,
                            payloadGranting(power("organization", OTHER_TENANT, "Onboarding", "Execute"))),
                    Reason.FOREIGN_DOMAIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
        }

        /** S7 of the EUD-272 security review: a tenant named like the platform domain does not own its power. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_thePlatformPowerIsOutsideATenantNamedLikeThePlatform() {
            // Given: an organization administrator of a tenant called "eudistack"
            Caller orgAdmin = caller(ORG, "eudistack", power("domain", "eudistack", "Onboarding", "Execute"));

            // When / Then: granting System · Administration still needs E9 (platform administrator only)
            expectReason(issueIn("eudistack", orgAdmin, EMPLOYEE_TYPE, null, payloadGranting(PLATFORM_ADMIN)),
                    Reason.FOREIGN_DOMAIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
        }

        /** E6, FR-09, point 11: product certification needs domain · tenant · Certification · Attest, for any user type. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_productCertificationNeedsTheCertificationPowerOfTheTenant() {
            StepVerifier.create(issue(caller(ORG, TENANT, CERTIFY), LABEL_TYPE, null, objectMapper.createObjectNode()))
                    .expectNextCount(1).verifyComplete();
            expectReason(issue(caller(ORG, TENANT, TENANT_ADMIN), LABEL_TYPE, null, objectMapper.createObjectNode()),
                    Reason.CERTIFICATION_POWER_REQUIRED);
            expectReason(issue(caller(ORG, TENANT, power("organization", TENANT, "Certification", "Attest")), LABEL_TYPE, null,
                    objectMapper.createObjectNode()), Reason.CERTIFICATION_POWER_REQUIRED);
            expectReason(issue(caller(ORG, TENANT, power("domain", OTHER_TENANT, "Certification", "Attest")), LABEL_TYPE, null,
                    objectMapper.createObjectNode()), Reason.CERTIFICATION_POWER_REQUIRED);
        }

        /** AC-07. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_userWithoutPowersCannotIssue() {
            expectReason(issue(caller(ORG, TENANT), EMPLOYEE_TYPE, null, payloadGranting()), Reason.OPERATOR_LACKS_ONBOARDING);
        }

        /** AC-05. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_onboardingPowerOfAnotherTenantCannotIssue() {
            expectReason(issue(caller(ORG, TENANT, power("domain", OTHER_TENANT, "Onboarding", "Execute")),
                    EMPLOYEE_TYPE, null, payloadGranting()), Reason.OPERATOR_LACKS_ONBOARDING);
        }

        /** AC-04. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_tokenOfAnotherTenantCannotIssue() {
            StepVerifier.create(issue(caller(ORG, OTHER_TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null, payloadGranting()))
                    .expectError(TenantMismatchException.class).verify();
        }

        /** The current profiles name the type by its configuration id: any version of the family is E6. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_productCertificationIsRecognizedByItsConfigurationIdFamily() {
            when(callerProvider.current()).thenReturn(Mono.just(caller(ORG, TENANT, TENANT_ADMIN)));
            expectReason(inTenant(service.authorizeIssuance("p", "gx.labelcredential.w3c.2", "gx.labelcredential.w3c.2",
                    null, objectMapper.createObjectNode()), TENANT), Reason.CERTIFICATION_POWER_REQUIRED);

            when(callerProvider.current()).thenReturn(Mono.just(caller(ORG, TENANT, CERTIFY)));
            StepVerifier.create(inTenant(service.authorizeIssuance("p", "gx.labelcredential.w3c.2", "gx.labelcredential.w3c.2",
                    null, objectMapper.createObjectNode()), TENANT)).expectNextCount(1).verifyComplete();
        }

        /** AC-11. */
        @Test
        void PowerAuthorizationService_authorizeIssuance_platformAdminFromThePlatformTenantCannotIssue() {
            expectReason(issueIn("platform", caller(ORG, "platform", PLATFORM_ADMIN), EMPLOYEE_TYPE, null, payloadGranting()),
                    Reason.PLATFORM_TENANT_READ_ONLY);
        }
    }

    // --- EUD-295: a reissue of a stored process is decided as issuing it ---

    @Nested
    class Reissue {

        private Mono<IssuanceAuthorization> reissue(Caller caller, String configurationId, String type,
                                                    String storedOrganization, JsonNode payload) {
            return inTenant(service.authorizeReissue(caller, "issuance-1", configurationId, type, storedOrganization,
                    payload), TENANT);
        }

        @Test
        void PowerAuthorizationService_authorizeReissue_organizationAdminReissuesAProcessOfItsOrganization() {
            StepVerifier.create(reissue(caller(ORG, TENANT, ORG_ADMIN), "config-id", EMPLOYEE_TYPE, ORG, payloadGranting()))
                    .assertNext(a -> assertThat(a.actionIds()).containsExactly("E1"))
                    .verifyComplete();
            assertThat(lastPermitDetails()).containsEntry("reissue", true)
                    .containsEntry("resourceId", "issuance-1")
                    .containsEntry("resourceOrganization", ORG);
        }

        /** S1 of the EUD-295 review: a power the caller may not grant is denied, as in an issuance. */
        @Test
        void PowerAuthorizationService_authorizeReissue_aPowerTheCallerMayNotGrantIsDenied() {
            expectReason(reissue(caller(ORG, TENANT, ORG_ADMIN), "config-id", EMPLOYEE_TYPE, ORG, payloadGranting(TENANT_ADMIN)),
                    Reason.TENANT_ADMIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
        }

        @Test
        void PowerAuthorizationService_authorizeReissue_aPowerTheCallerMayGrantIsPermitted() {
            StepVerifier.create(reissue(caller(ORG, TENANT, PLATFORM_ADMIN), "config-id", EMPLOYEE_TYPE, ORG,
                            payloadGranting(TENANT_ADMIN)))
                    .assertNext(a -> assertThat(a.actionIds()).contains("E4"))
                    .verifyComplete();
        }

        /** Decision 1 of the round-2 review: a product certification is E6, not E1. */
        @Test
        void PowerAuthorizationService_authorizeReissue_productCertificationNeedsE6() {
            StepVerifier.create(reissue(caller(ORG, TENANT, CERTIFY), "gx.labelcredential.w3c.2", LABEL_TYPE, ORG,
                            objectMapper.createObjectNode()))
                    .assertNext(a -> assertThat(a.actionIds()).containsExactly("E6"))
                    .verifyComplete();
            expectReason(reissue(caller(ORG, TENANT, ORG_ADMIN), "gx.labelcredential.w3c.2", LABEL_TYPE, ORG,
                    objectMapper.createObjectNode()), Reason.CERTIFICATION_POWER_REQUIRED);
        }

        /** AC-06: who may issue only for its own organization finds another's process as not found. */
        @Test
        void PowerAuthorizationService_authorizeReissue_anotherOrganizationWithoutE2IsNotFound() {
            StepVerifier.create(reissue(caller(ORG, TENANT, ORG_ADMIN), "config-id", EMPLOYEE_TYPE, OTHER_ORG,
                            payloadGranting(TENANT_ADMIN)))
                    .expectError(IssuanceNotFoundException.class)
                    .verify();
        }

        /** AC-11: who may not issue at all is denied before the scope is looked at. */
        @Test
        void PowerAuthorizationService_authorizeReissue_userWithoutPowersIsDeniedAlsoOnAnotherOrganization() {
            expectReason(reissue(caller(ORG, TENANT), "config-id", EMPLOYEE_TYPE, OTHER_ORG, payloadGranting()),
                    Reason.OPERATOR_LACKS_ONBOARDING);
        }

        @Test
        void PowerAuthorizationService_authorizeReissue_tenantAdminReissuesInAnotherOrganizationAsE2() {
            StepVerifier.create(reissue(caller(ORG, TENANT, TENANT_ADMIN), "config-id", EMPLOYEE_TYPE, OTHER_ORG,
                            payloadGranting()))
                    .assertNext(a -> assertThat(a.actionIds()).containsExactly("E1", "E2"))
                    .verifyComplete();
        }

        /** W2 of the EUD-295 review: stored content with two readings of a power is not reissued, as it is not issued. */
        @Test
        void PowerAuthorizationService_authorizeReissue_aPowerWhoseFieldAndAliasDifferIsRejected() throws Exception {
            ObjectNode payload = objectMapper.createObjectNode();
            payload.putArray("power").add(objectMapper.readTree(
                    "{\"type\":\"organization\",\"domain\":\"sandbox\",\"function\":\"Onboarding\",\"tmf_function\":\"Nope\",\"action\":[\"Execute\"]}"));

            StepVerifier.create(reissue(caller(ORG, TENANT, PLATFORM_ADMIN), "config-id", EMPLOYEE_TYPE, ORG, payload))
                    .expectError(PayloadValidationException.class)
                    .verify();
            assertThat(lastDenyDetails(PowerAuthorizationServiceImpl.POWER_ALIAS_CONFLICT))
                    .containsEntry("reissue", true)
                    .containsEntry("resourceId", "issuance-1");
        }

        @Test
        void PowerAuthorizationService_authorizeReissue_tokenOfAnotherTenantIsDenied() {
            StepVerifier.create(reissue(caller(ORG, OTHER_TENANT, TENANT_ADMIN), "config-id", EMPLOYEE_TYPE, ORG,
                            payloadGranting()))
                    .expectError(TenantMismatchException.class)
                    .verify();
        }

        @Test
        void PowerAuthorizationService_authorizeReissue_platformAdminFromThePlatformTenantCannotReissue() {
            expectReason(inTenant(service.authorizeReissue(caller(ORG, "platform", PLATFORM_ADMIN), "issuance-1",
                    "config-id", EMPLOYEE_TYPE, ORG, payloadGranting()), "platform"), Reason.PLATFORM_TENANT_READ_ONLY);
        }
    }

    // --- FR-13: the trace of every decision ---

    /** AC-14: every decision, permitted or denied, is audited with who, power, resource, result and reason. */
    // --- attestation catalogue (K2, EUD-266) ---

    @Nested
    class Catalog {

        private Mono<AuthorizationDecision> changeCatalog(Caller caller, String tenant) {
            return inTenant(service.authorize(CHANGE_CATALOG, caller, null, null), tenant);
        }

        /** The power alone makes the tenant administrator, whatever organization holds it. */
        @Test
        void PowerAuthorizationService_authorize_tenantAdminOfAnyOrganizationChangesTheCatalog() {
            StepVerifier.create(changeCatalog(caller(OTHER_ORG, TENANT, TENANT_ADMIN), TENANT))
                    .expectNextCount(1).verifyComplete();
        }

        @Test
        void PowerAuthorizationService_authorize_platformAdminInsideATenantChangesTheCatalog() {
            StepVerifier.create(changeCatalog(caller(ORG, TENANT, PLATFORM_ADMIN), TENANT))
                    .expectNextCount(1).verifyComplete();
        }

        /** EUD-253 AC-06: the domain-type power of the governing organization does not change the catalogue. */
        @Test
        void PowerAuthorizationService_authorize_organizationAdminCannotChangeTheCatalog() {
            expectReason(changeCatalog(caller(ORG, TENANT, ORG_ADMIN), TENANT), Reason.OPERATOR_LACKS_ONBOARDING);
            lastDenyDetails("operator_lacks_onboarding");
        }

        @Test
        void PowerAuthorizationService_authorize_userWithoutPowersCannotChangeTheCatalog() {
            expectReason(changeCatalog(caller(ORG, TENANT, CERTIFY), TENANT), Reason.OPERATOR_LACKS_ONBOARDING);
        }

        @Test
        void PowerAuthorizationService_authorize_platformAdminFromThePlatformTenantOnlyReadsTheCatalog() {
            expectReason(changeCatalog(caller(ORG, "platform", PLATFORM_ADMIN), "platform"), Reason.PLATFORM_TENANT_READ_ONLY);
        }

        @Test
        void PowerAuthorizationService_authorize_tenantAdminOfAnotherTenantIsATenantMismatch() {
            StepVerifier.create(changeCatalog(caller(ORG, OTHER_TENANT, power("organization", OTHER_TENANT, "Onboarding", "Execute")), TENANT))
                    .expectError(TenantMismatchException.class).verify();
        }
    }

    @Nested
    class Audit {

        /** FR-13: probing ids does not read as a permitted access to a process. */
        @Test
        void PowerAuthorizationService_authorize_aProcessThatIsNotInTheTenantIsTracedAsNotFound() {
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, TENANT_ADMIN), null)).expectNextCount(1).verifyComplete();

            assertThat(lastPermitDetails()).containsEntry("resourceFound", false);
        }

        @Test
        void PowerAuthorizationService_authorize_aProcessOfTheTenantIsNotTracedAsNotFound() {
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, TENANT_ADMIN), OTHER_ORG)).expectNextCount(1).verifyComplete();

            assertThat(lastPermitDetails()).doesNotContainKey("resourceFound");
        }

        @Test
        void PowerAuthorizationService_authorize_permittedDecisionIsAuditedWithWhoPowerAndResource() {
            // When
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, TENANT_ADMIN), OTHER_ORG)).expectNextCount(1).verifyComplete();

            // Then
            verify(auditService).auditSuccess(eq("authorization.permit"), eq(attestationOf(ORG)), eq("action"), eq(REVOKE), any());
            assertThat(lastPermitDetails()).containsEntry("callerAttestationId", attestationOf(ORG))
                    .containsEntry("callerOrganization", ORG)
                    .containsEntry("recognizedByPower", "organization · sandbox · Onboarding · Execute")
                    .containsEntry("resourceOrganization", OTHER_ORG)
                    .containsEntry("resourceId", "issuance-1")
                    .containsEntry("scope", Scope.ANY_ORGANIZATION.value());
        }

        @Test
        void PowerAuthorizationService_authorize_deniedDecisionIsAuditedWithWhoPowerResourceAndReason() {
            // When
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, ORG_ADMIN), OTHER_ORG))
                    .expectError(IssuanceNotFoundException.class).verify();

            // Then
            verify(auditService).auditFailure(eq("authorization.deny"), eq(attestationOf(ORG)), eq("resource_out_of_scope"), any());
            assertThat(lastDenyDetails("resource_out_of_scope"))
                    .containsEntry("recognizedByPower", "domain · sandbox · Onboarding · Execute")
                    .containsEntry("resourceOrganization", OTHER_ORG)
                    .containsEntry("resourceId", "issuance-1");
            verify(auditService, never()).auditSuccess(eq("authorization.permit"), any(), any(), any(), any());
        }

        @Test
        void PowerAuthorizationService_authorizeIssuance_deniedForAMissingPowerIsAuditedWithThePowerEvaluated() {
            // Given
            when(callerProvider.current()).thenReturn(Mono.just(caller(ORG, TENANT, ORG_ADMIN)));

            // When
            expectReason(inTenant(service.authorizeIssuance("process-1", "gx.labelcredential.w3c.2", LABEL_TYPE,
                    null, objectMapper.createObjectNode()), TENANT), Reason.CERTIFICATION_POWER_REQUIRED);

            // Then
            assertThat(lastDenyDetails(Reason.CERTIFICATION_POWER_REQUIRED.getCode()))
                    .containsEntry("powerEvaluated", "domain · {tenant} · Certification · Attest")
                    .containsEntry("processId", "process-1");
        }

        /** §10.3: the trace identifies the caller by its attestation, never by personal data. */
        @Test
        void PowerAuthorizationService_authorize_traceCarriesNoSubject() {
            // When
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, TENANT_ADMIN), ORG)).expectNextCount(1).verifyComplete();

            // Then
            assertThat(lastPermitDetails()).doesNotContainKeys("callerSubject", "subject", "email");
        }

        @Test
        void PowerAuthorizationService_authorize_actorFallsBackToTheTokenIdWithoutAttestationId() {
            // Given
            Caller withoutAttestation = new Caller(ORG, List.of(TENANT_ADMIN), TENANT, EMPLOYEE_TYPE, "jti-only");

            // When
            StepVerifier.create(decide(REVOKE, withoutAttestation, ORG)).expectNextCount(1).verifyComplete();

            // Then
            verify(auditService).auditSuccess(eq("authorization.permit"), eq("jti-only"), eq("action"), eq(REVOKE), any());
        }
    }

    // --- Power domain of the tenant (tenant_registry.power_domain) ---

    /**
     * Tenant {@code dome-dev2} recognizes the powers of client DOME ({@code domain: "DOME"}): every power
     * decision compares with the power domain, while the data tenant, the token's tenant and the trace stay
     * {@code dome-dev2}.
     */
    @Nested
    class PowerDomain {

        private static final String DOME_TENANT = "dome-dev2";
        private static final String DOME = "DOME";
        private static final Power DOME_TENANT_ADMIN = power("organization", DOME, "Onboarding", "Execute");
        private static final Power DOME_ORG_ADMIN = power("domain", DOME, "Onboarding", "Execute");
        private static final Power DOME_CERTIFY = power("domain", DOME, "Certification", "Attest");

        private <T> Mono<T> inDomeTenant(Mono<T> mono) {
            return inTenantWithPowerDomain(mono, DOME_TENANT, DOME);
        }

        private <T> Mono<T> inTenantWithPowerDomain(Mono<T> mono, String tenant, String powerDomain) {
            when(tenantRegistryService.getPowerDomain(tenant)).thenReturn(Mono.just(powerDomain));
            return inTenant(mono, tenant);
        }

        private Mono<IssuanceAuthorization> issueInDome(Caller caller, String credentialType, JsonNode payload) {
            when(callerProvider.current()).thenReturn(Mono.just(caller));
            return inDomeTenant(service.authorizeIssuance("process-1", "config-id", credentialType, null, payload));
        }

        @Test
        void PowerAuthorizationService_recognize_powersOfThePowerDomainRecognizeTenantAndOrganizationAdmins() {
            // When / Then: organization · DOME is the tenant administrator of dome-dev2
            StepVerifier.create(inDomeTenant(service.recognize(caller(ORG, DOME_TENANT, DOME_TENANT_ADMIN))))
                    .assertNext(r -> {
                        assertThat(r.userType()).isEqualTo(RecognizedCaller.TENANT_ADMIN);
                        assertThat(r.tenant()).isEqualTo(DOME_TENANT);
                        assertThat(r.powerDomain()).isEqualTo(DOME);
                    })
                    .verifyComplete();
            // ...and domain · DOME its organization administrator
            StepVerifier.create(inDomeTenant(service.recognize(caller(ORG, DOME_TENANT, DOME_ORG_ADMIN))))
                    .assertNext(r -> assertThat(r.userType()).isEqualTo(RecognizedCaller.ORGANIZATION_ADMIN))
                    .verifyComplete();
        }

        @Test
        void PowerAuthorizationService_recognize_aPowerOfTheTenantNameIsRefusedWhenThePowerDomainIsAnother() {
            // Given: a power whose domain is the tenant name, in a tenant whose power domain is DOME
            Caller tenantNamed = caller(ORG, DOME_TENANT, power("organization", "DOME-DEV2", "Onboarding", "Execute"));

            // When / Then: it recognizes no administrator
            StepVerifier.create(inDomeTenant(service.recognize(tenantNamed)))
                    .assertNext(r -> assertThat(r.userType()).isEqualTo(RecognizedCaller.USER))
                    .verifyComplete();
            expectReason(issueInDome(tenantNamed, EMPLOYEE_TYPE, payloadGranting()), Reason.OPERATOR_LACKS_ONBOARDING);
        }

        @Test
        void PowerAuthorizationService_recognize_withoutPowerDomainInContextKeepsTheTenantName() {
            // Given: no power domain in the context (null power_domain): the tenant name, as before
            Caller dome = caller(ORG, DOME_TENANT, DOME_TENANT_ADMIN);

            // When / Then
            StepVerifier.create(inTenant(service.recognize(dome), DOME_TENANT))
                    .assertNext(r -> {
                        assertThat(r.userType()).isEqualTo(RecognizedCaller.USER);
                        assertThat(r.powerDomain()).isEqualTo(DOME_TENANT);
                    })
                    .verifyComplete();
            StepVerifier.create(inTenant(service.recognize(caller(ORG, DOME_TENANT,
                            power("organization", DOME_TENANT, "Onboarding", "Execute"))), DOME_TENANT))
                    .assertNext(r -> assertThat(r.userType()).isEqualTo(RecognizedCaller.TENANT_ADMIN))
                    .verifyComplete();
        }

        @Test
        void PowerAuthorizationService_recognize_theTokenMustStillBeForTheTenantNotThePowerDomain() {
            StepVerifier.create(inDomeTenant(service.recognize(caller(ORG, DOME, DOME_TENANT_ADMIN))))
                    .expectError(TenantMismatchException.class)
                    .verify();
        }

        @Test
        void PowerAuthorizationService_authorize_organizationAdminOfThePowerDomainActsOnItsOrganization() {
            StepVerifier.create(inDomeTenant(service.authorize(REVOKE, caller(ORG, DOME_TENANT, DOME_ORG_ADMIN), ORG, "issuance-1")))
                    .assertNext(d -> assertThat(d.scope()).isEqualTo(Scope.OWN_ORGANIZATION))
                    .verifyComplete();
            assertThat(lastPermitDetails()).containsEntry("tenant", DOME_TENANT).containsEntry("powerDomain", DOME);
        }

        @Test
        void PowerAuthorizationService_authorizeIssuance_tenantAdminGrantsPowersOfThePowerDomainWithE3AndE5NotE9() {
            StepVerifier.create(issueInDome(caller(ORG, DOME_TENANT, DOME_TENANT_ADMIN), EMPLOYEE_TYPE,
                            payloadGranting(DOME_ORG_ADMIN, DOME_CERTIFY)))
                    .assertNext(a -> assertThat(a.actionIds()).contains("E3", "E5").doesNotContain("E9"))
                    .verifyComplete();
        }

        @Test
        void PowerAuthorizationService_authorizeIssuance_platformAdminGrantsTheTenantAdminPowerOfThePowerDomainWithE4() {
            StepVerifier.create(issueInDome(caller(ORG, DOME_TENANT, PLATFORM_ADMIN), EMPLOYEE_TYPE,
                            payloadGranting(DOME_TENANT_ADMIN)))
                    .assertNext(a -> assertThat(a.actionIds()).contains("E4").doesNotContain("E9"))
                    .verifyComplete();
            expectReason(issueInDome(caller(ORG, DOME_TENANT, DOME_TENANT_ADMIN), EMPLOYEE_TYPE,
                    payloadGranting(DOME_TENANT_ADMIN)), Reason.TENANT_ADMIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
        }

        @Test
        void PowerAuthorizationService_authorizeIssuance_grantingAPowerOfTheTenantNameIsForeignWhenThePowerDomainIsAnother() {
            expectReason(issueInDome(caller(ORG, DOME_TENANT, DOME_TENANT_ADMIN), EMPLOYEE_TYPE,
                            payloadGranting(power("domain", DOME_TENANT, "Onboarding", "Execute"))),
                    Reason.FOREIGN_DOMAIN_DELEGATION_REQUIRES_PLATFORM_ADMIN);
        }

        @Test
        void PowerAuthorizationService_authorizeIssuance_productCertificationNeedsTheCertificationPowerOfThePowerDomain() {
            StepVerifier.create(issueInDome(caller(ORG, DOME_TENANT, DOME_CERTIFY), LABEL_TYPE, objectMapper.createObjectNode()))
                    .assertNext(a -> assertThat(a.actionIds()).contains("E6"))
                    .verifyComplete();
            expectReason(issueInDome(caller(ORG, DOME_TENANT, power("domain", DOME_TENANT, "Certification", "Attest")),
                    LABEL_TYPE, objectMapper.createObjectNode()), Reason.CERTIFICATION_POWER_REQUIRED);
        }

        @Test
        void PowerAuthorizationService_recognize_aPlatformDomainAsPowerDomainIsIgnoredForTheTenantName() {
            // Given: a registry that sets EUDISTACK as the power domain of sandbox (misconfiguration)
            Caller platformHolder = caller(ORG, TENANT, power("organization", "EUDISTACK", "Onboarding", "Execute"));

            // When / Then: the platform's domain does not make anyone sandbox's administrator...
            StepVerifier.create(inTenantWithPowerDomain(service.recognize(platformHolder), TENANT, "EUDISTACK"))
                    .assertNext(r -> {
                        assertThat(r.userType()).isEqualTo(RecognizedCaller.USER);
                        assertThat(r.powerDomain()).isEqualTo(TENANT);
                    })
                    .verifyComplete();
            // ...and the tenant name keeps working
            StepVerifier.create(inTenantWithPowerDomain(service.recognize(caller(ORG, TENANT, TENANT_ADMIN)), TENANT, "eudistack"))
                    .assertNext(r -> assertThat(r.userType()).isEqualTo(RecognizedCaller.TENANT_ADMIN))
                    .verifyComplete();
        }

        @Test
        void PowerAuthorizationService_recognize_aBlankPowerDomainIsTheTenantName() {
            StepVerifier.create(inTenantWithPowerDomain(service.recognize(caller(ORG, TENANT, TENANT_ADMIN)), TENANT, " "))
                    .assertNext(r -> assertThat(r.powerDomain()).isEqualTo(TENANT))
                    .verifyComplete();
        }
    }

    @Nested
    @DisplayName("Power domain read from the tenant registry")
    class PowerDomainFromRegistry {

        private static final String DOME_TENANT = "dome-dev2";
        private static final String DOME = "DOME";

        @Test
        @DisplayName("recognize uses the power domain the registry holds for the request's tenant")
        void recognize_tenantWithPowerDomainInRegistry_recognizesWithThatDomain() {
            // Arrange
            when(tenantRegistryService.getPowerDomain(DOME_TENANT)).thenReturn(Mono.just(DOME));
            Caller domeTenantAdmin = caller(ORG, DOME_TENANT, power("organization", DOME, "Onboarding", "Execute"));

            // Act
            Mono<RecognizedCaller> result = inTenant(service.recognize(domeTenantAdmin), DOME_TENANT);

            // Assert
            StepVerifier.create(result)
                    .assertNext(recognized -> {
                        assertThat(recognized.powerDomain()).isEqualTo(DOME);
                        assertThat(recognized.userType()).isEqualTo(RecognizedCaller.TENANT_ADMIN);
                    })
                    .verifyComplete();
            verify(tenantRegistryService).getPowerDomain(DOME_TENANT);
        }

        @Test
        @DisplayName("authorize fails without auditing a decision when the registry cannot be read")
        void authorize_registryUnavailable_propagatesErrorWithoutAuditingADecision() {
            // Arrange
            IllegalStateException registryDown = new IllegalStateException("tenant registry unavailable");
            when(tenantRegistryService.getPowerDomain(TENANT)).thenReturn(Mono.error(registryDown));

            // Act
            Mono<AuthorizationDecision> result =
                    inTenant(service.authorize(QUERY, caller(ORG, TENANT, TENANT_ADMIN), null, null), TENANT);

            // Assert
            StepVerifier.create(result)
                    .verifyErrorSatisfies(error -> assertThat(error).isSameAs(registryDown));
            verifyNoInteractions(auditService);
        }

        @Test
        @DisplayName("recognize fails closed without reading the registry when the request has no tenant")
        void recognize_noTenantInContext_failsWithoutReadingRegistry() {
            // Arrange
            Caller tenantAdmin = caller(ORG, TENANT, TENANT_ADMIN);

            // Act
            Mono<RecognizedCaller> result = service.recognize(tenantAdmin);

            // Assert
            StepVerifier.create(result).verifyError(TenantMismatchException.class);
            verify(tenantRegistryService, never()).getPowerDomain(anyString());
        }
    }

    // --- AuthorizationDecision of the audit trail ---

    @Nested
    class AuditedDecision {

        @Test
        void authorize_permitted_stagesASuccessWithTheActionTheUserTypeAndTheTargetOrganization() {
            // When
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, ORG_ADMIN), ORG)).expectNextCount(1).verifyComplete();

            // Then
            AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
            assertThat(entry.type()).isEqualTo(AuditEventType.AUTHORIZATION_DECISION);
            assertThat(entry.result()).isEqualTo(AuditResult.SUCCESS);
            assertThat(entry.resource()).isEqualTo("issuance:issuance-1");
            assertThat(entry.details()).containsEntry("requested_action", REVOKE)
                    .containsEntry("user_type", RecognizedCaller.ORGANIZATION_ADMIN)
                    .containsEntry("target_organization", ORG);
        }

        @Test
        void authorize_resourceOfAnotherOrganization_stagesDeniedOutOfScope() {
            // When
            StepVerifier.create(decide(REVOKE, caller(ORG, TENANT, ORG_ADMIN), OTHER_ORG))
                    .expectError(IssuanceNotFoundException.class).verify();

            // Then
            AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
            assertThat(entry.result()).isEqualTo(AuditResult.DENIED);
            assertThat(entry.reason()).isEqualTo("OutOfScope");
        }

        @Test
        void authorize_callerWithoutThePower_stagesDeniedPowerMissing() {
            // When
            expectReason(decide(REVOKE, caller(ORG, TENANT), ORG), Reason.OPERATOR_LACKS_ONBOARDING);

            // Then
            AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
            assertThat(entry.reason()).isEqualTo("PowerMissing");
            assertThat(entry.details()).containsEntry("user_type", RecognizedCaller.USER);
        }

        @Test
        void authorize_tokenOfAnotherTenant_stagesDeniedTenantMismatchWithTheUserTypeItWouldHave() {
            // When
            StepVerifier.create(decide(REVOKE, caller(ORG, "platform", PLATFORM_ADMIN), ORG))
                    .expectError(TenantMismatchException.class).verify();

            // Then
            AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
            assertThat(entry.reason()).isEqualTo("TenantMismatch");
            assertThat(entry.details()).containsKey("user_type");
        }

        @Test
        void authorizeIssuance_permitted_stagesOneDecisionForTheProcess() {
            // When
            StepVerifier.create(issue(caller(ORG, TENANT, TENANT_ADMIN), EMPLOYEE_TYPE, null, payloadGranting()))
                    .expectNextCount(1).verifyComplete();

            // Then
            assertThat(auditTrail.stagedInNewTransaction()).hasSize(1);
            AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
            assertThat(entry.resource()).isEqualTo("issuance:process-1");
            assertThat(entry.result()).isEqualTo(AuditResult.SUCCESS);
        }
    }
}
