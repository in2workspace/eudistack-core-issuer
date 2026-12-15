package es.in2.issuer.backend.shared.domain.policy.service.impl;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.issuer.backend.shared.domain.exception.IssuanceNotFoundException;
import es.in2.issuer.backend.shared.domain.exception.LearIssuancePolicyException;
import es.in2.issuer.backend.shared.domain.exception.LearIssuancePolicyException.Reason;
import es.in2.issuer.backend.shared.domain.exception.PayloadValidationException;
import es.in2.issuer.backend.shared.domain.exception.TenantMismatchException;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.AuthorizationAuditEvents;
import es.in2.issuer.backend.shared.domain.model.audit.AuthorizationAuditEvents.Decision;
import es.in2.issuer.backend.shared.domain.model.dto.credential.lear.Power;
import es.in2.issuer.backend.shared.domain.model.port.AuthorizationMatrixProvider;
import es.in2.issuer.backend.shared.domain.model.port.CallerProvider;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationDecision;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationMatrix;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationMatrix.ActionRule;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationMatrix.Scope;
import es.in2.issuer.backend.shared.domain.policy.AuthorizationMatrix.UserTypeRule;
import es.in2.issuer.backend.shared.domain.policy.Caller;
import es.in2.issuer.backend.shared.domain.policy.IssuanceAuthorization;
import es.in2.issuer.backend.shared.domain.policy.RecognizedCaller;
import es.in2.issuer.backend.shared.domain.policy.service.PowerAuthorizationService;
import es.in2.issuer.backend.shared.domain.service.AuditService;
import es.in2.issuer.backend.shared.domain.service.TenantRegistryService;
import es.in2.issuer.backend.shared.domain.spi.AuditTrailPort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Objects;

import static es.in2.issuer.backend.shared.domain.util.Constants.PLATFORM_TENANT;
import static es.in2.issuer.backend.shared.domain.util.Constants.TENANT_DOMAIN_CONTEXT_KEY;

/**
 * Registered as a bean by {@code PowerAuthorizationConfig} (infrastructure): the decision point is
 * domain code and imports nothing from Spring (hexagonal-discipline).
 */
@Slf4j
@RequiredArgsConstructor
public class PowerAuthorizationServiceImpl implements PowerAuthorizationService {

    static final String EVENT_PERMIT = "authorization.permit";
    static final String EVENT_DENY = "authorization.deny";
    static final String RESOURCE_OUT_OF_SCOPE = "resource_out_of_scope";
    static final String POWER_ALIAS_CONFLICT = "power_alias_conflict";

    private static final String ACTION = "action";
    private static final String RESOURCE_ORGANIZATION = "resourceOrganization";

    /** Denial code of each action that is not simply "the caller has no power for it". */
    private static final Map<String, Reason> DENIAL_REASONS = Map.of(
            ISSUE_ON_BEHALF, Reason.ON_BEHALF_REQUIRES_TENANT_ADMIN,
            "E3", Reason.ONBOARDING_DELEGATION_REQUIRES_TENANT_ADMIN,
            "E4", Reason.TENANT_ADMIN_DELEGATION_REQUIRES_PLATFORM_ADMIN,
            "E5", Reason.CERTIFICATION_DELEGATION_REQUIRES_TENANT_ADMIN,
            "E9", Reason.FOREIGN_DOMAIN_DELEGATION_REQUIRES_PLATFORM_ADMIN,
            ISSUE_PRODUCT_CERTIFICATION, Reason.CERTIFICATION_POWER_REQUIRED);

    private final AuthorizationMatrixProvider matrixProvider;
    private final CallerProvider callerProvider;
    private final AuditService auditService;
    private final AuditTrailPort auditTrail;
    private final ObjectMapper objectMapper;
    private final TenantRegistryService tenantRegistryService;

    @Override
    public Mono<RecognizedCaller> recognize(Caller caller) {
        return requestTenant().flatMap(request -> Mono.fromCallable(() -> {
            requireTenantMatch(caller, request.tenant(), new Trace(null, caller, request.tenant()));
            return recognize(matrixProvider.current(), caller, request.tenant(), request.powerDomain());
        }));
    }

    @Override
    public Mono<AuthorizationDecision> authorize(String actionId, String resourceOrganization, String resourceId) {
        return callerProvider.current()
                .flatMap(caller -> authorize(actionId, caller, resourceOrganization, resourceId));
    }

    @Override
    public Mono<AuthorizationDecision> authorizeQuery(String resourceOrganization, String resourceId) {
        return callerProvider.current().flatMap(caller ->
                authorize(caller.isSystem() ? QUERY_FROM_SYSTEM : QUERY, caller, resourceOrganization, resourceId));
    }

    @Override
    public Mono<AuthorizationDecision> authorize(String actionId, Caller caller, String resourceOrganization,
                                                 String resourceId) {
        return requestTenant().flatMap(request -> {
            Trace trace = new Trace(actionId, caller, request.tenant())
                    .with(RESOURCE_ORGANIZATION, resourceOrganization)
                    .with("resourceId", resourceId);
            return recorded(trace, resourceOf(request.tenant(), resourceOrganization, resourceId),
                    Mono.defer(() -> decide(trace, actionId, caller, request, resourceOrganization, resourceId)));
        });
    }

    /** The object a decision is about, as the catalogue's {@code <kind>:<id>} resource. */
    private static String resourceOf(String tenant, String resourceOrganization, String resourceId) {
        if (resourceId != null) {
            return "issuance:" + resourceId;
        }
        return resourceOrganization != null ? "organization:" + resourceOrganization : "tenant:" + tenant;
    }

    private Mono<AuthorizationDecision> decide(Trace trace, String actionId, Caller caller, RequestTenant request,
                                               String resourceOrganization, String resourceId) {
        AuthorizationMatrix matrix = matrixProvider.current();
        // Recognized first: a denial for a token of another tenant also says what the caller is.
        RecognizedCaller recognized = recognize(matrix, caller, request.tenant(), request.powerDomain());
        trace.recognized(recognized, recognizingPower(matrix, recognized));
        requireTenantMatch(caller, request.tenant(), trace);
        // FR-13: probing ids reads as such. The cross-tenant view may still find it in another schema.
        if (resourceId != null && resourceOrganization == null && !recognized.crossTenantView()) {
            trace.with("resourceFound", false);
        }

        Scope scope;
        try {
            scope = evaluate(matrix.action(actionId), actionId, recognized, trace);
        } catch (LearIssuancePolicyException denied) {
            return Mono.error(denied);
        }
        if (scope == Scope.OWN_ORGANIZATION && resourceOrganization != null
                && !resourceOrganization.equals(recognized.organizationIdentifier())) {
            deny(trace, RESOURCE_OUT_OF_SCOPE);
            return Mono.error(new IssuanceNotFoundException("No issuance found for the given id"));
        }
        permit(trace.with("scope", scope.value()));
        return Mono.just(new AuthorizationDecision(actionId, recognized, scope));
    }

    @Override
    public Mono<IssuanceAuthorization> authorizeIssuance(String processId, String credentialConfigurationId, String credentialType,
                                                         String requestedOrganization, JsonNode payload) {
        return callerProvider.current()
                .flatMap(caller -> requestTenant().flatMap(request -> Mono.defer(() -> decideIssuance(
                        processId, credentialConfigurationId, credentialType, requestedOrganization, payload, caller, request))));
    }

    private Mono<IssuanceAuthorization> decideIssuance(String processId, String credentialConfigurationId, String credentialType,
                                                       String requestedOrganization, JsonNode payload, Caller caller,
                                                       RequestTenant request) {
        Trace trace = new Trace(ISSUE_OWN, caller, request.tenant())
                .with("processId", processId)
                .with("credentialConfigurationId", credentialConfigurationId);
        return recorded(trace, "issuance:" + processId, Mono.defer(() -> decideIssuance(
                trace, credentialConfigurationId, credentialType, requestedOrganization, payload, caller, request)));
    }

    private Mono<IssuanceAuthorization> decideIssuance(Trace trace, String credentialConfigurationId, String credentialType,
                                                       String requestedOrganization, JsonNode payload, Caller caller,
                                                       RequestTenant request) {
        AuthorizationMatrix matrix = matrixProvider.current();
        RecognizedCaller recognized = recognize(matrix, caller, request.tenant(), request.powerDomain());
        trace.recognized(recognized, recognizingPower(matrix, recognized));
        requireTenantMatch(caller, request.tenant(), trace);

        String organization = requestedOrganization == null || requestedOrganization.isBlank()
                ? caller.organizationIdentifier() : requestedOrganization;
        trace.with("organization", organization);

        if (hasPowerWithConflictingAlias(payload)) {
            deny(trace, POWER_ALIAS_CONFLICT);
            return Mono.error(new PayloadValidationException("A power names a field twice with different values",
                    List.of(new PayloadValidationException.Violation("$.power",
                            "a field and its tmf_ alias must have the same value"))));
        }

        List<String> actionIds = issuanceActions(matrix, List.of(credentialConfigurationId, String.valueOf(credentialType)),
                organization, caller, payload, recognized.powerDomain());
        try {
            for (String actionId : actionIds) {
                trace.action(actionId);
                evaluate(matrix.action(actionId), actionId, recognized, trace);
            }
        } catch (LearIssuancePolicyException denied) {
            return Mono.error(denied);
        }
        trace.action(String.join(",", actionIds));

        // Whether the tenant issues the type is the catalog's decision, checked by the issuance before
        // the schema and this decision (EUD-254 §3; EUD-253 1.0.0 retired its AC-15).
        permit(trace);
        return Mono.just(new IssuanceAuthorization(recognized, organization, actionIds));
    }

    @Override
    public Mono<IssuanceAuthorization> authorizeReissue(Caller caller, String processId, String credentialConfigurationId,
                                                        String credentialType, String resourceOrganization, JsonNode payload) {
        return requestTenant().flatMap(request -> Mono.defer(() -> decideReissue(
                caller, processId, credentialConfigurationId, credentialType, resourceOrganization, payload, request)));
    }

    /**
     * The actions of {@link #decideIssuance} on a stored process -- base, E2, grants -- then the alias
     * check of {@link #decideIssuance}. Whether the type is still enabled in the tenant is not a decision by
     * powers: the renewal checks it after this (EUD-268, decision of the Tech Lead). The caller decides first, without the stored type
     * or content, whether it may issue anything and whether it has scope (E2) on the process, so a
     * denial here only reaches who may issue in its organization (EUD-295 ac.md, "Permiso y ámbito").
     * A denied E2 still reads as not found, in case a caller does not check the scope first.
     */
    private Mono<IssuanceAuthorization> decideReissue(Caller caller, String processId, String credentialConfigurationId,
                                                      String credentialType, String resourceOrganization, JsonNode payload,
                                                      RequestTenant request) {
        AuthorizationMatrix matrix = matrixProvider.current();
        String organization = Objects.requireNonNullElse(resourceOrganization, "");
        Trace trace = new Trace(ISSUE_OWN, caller, request.tenant())
                .with("reissue", true)
                .with(RESOURCE_ORGANIZATION, organization)
                .with("resourceId", processId)
                .with("credentialConfigurationId", credentialConfigurationId);
        requireTenantMatch(caller, request.tenant(), trace);
        RecognizedCaller recognized = recognize(matrix, caller, request.tenant(), request.powerDomain());
        trace.recognized(recognized, recognizingPower(matrix, recognized));

        List<String> actionIds = issuanceActions(matrix, List.of(credentialConfigurationId, String.valueOf(credentialType)),
                organization, caller, payload, recognized.powerDomain());
        for (String actionId : actionIds) {
            trace.action(actionId);
            try {
                evaluate(matrix.action(actionId), actionId, recognized, trace);
            } catch (LearIssuancePolicyException denied) {
                // E2 denied to who may issue for its own organization: out of scope, read as not found.
                return Mono.error(ISSUE_ON_BEHALF.equals(actionId)
                        ? new IssuanceNotFoundException("No issuance found for the given id")
                        : denied);
            }
        }
        trace.action(String.join(",", actionIds));
        // A Draft created before EUD-272 may carry a power whose field and tmf_ alias differ: it could not
        // be issued today, so it is not reissued either. Checked once the scope is decided, so a process out
        // of scope still answers as not found (EUD-295 review W2).
        if (hasPowerWithConflictingAlias(payload)) {
            deny(trace, POWER_ALIAS_CONFLICT);
            return Mono.error(new PayloadValidationException("A power names a field twice with different values",
                    List.of(new PayloadValidationException.Violation("$.power",
                            "a field and its tmf_ alias must have the same value"))));
        }

        permit(trace);
        return Mono.just(new IssuanceAuthorization(recognized, organization, actionIds));
    }

    /**
     * The actions an issuance needs: the base one for its type (E6 for product certifications, E1
     * otherwise), E2 when it is for another organization, and one grant action per power it carries.
     */
    private List<String> issuanceActions(AuthorizationMatrix matrix, List<String> typeNames, String organization,
                                         Caller caller, JsonNode payload, String powerDomain) {
        List<String> ids = new ArrayList<>();
        ActionRule certification = matrix.action(ISSUE_PRODUCT_CERTIFICATION);
        boolean productCertification = certification != null && certification.credentialTypesOrEmpty().stream()
                .anyMatch(pattern -> typeNames.stream().anyMatch(name -> typeMatches(pattern, name)));
        ids.add(productCertification ? ISSUE_PRODUCT_CERTIFICATION : ISSUE_OWN);
        if (!Objects.equals(organization, caller.organizationIdentifier())) {
            ids.add(ISSUE_ON_BEHALF);
        }
        for (Power granted : grantedPowers(payload)) {
            String grantAction = grantAction(matrix, granted, powerDomain);
            if (grantAction != null && !ids.contains(grantAction)) {
                ids.add(grantAction);
            }
        }
        return ids;
    }

    /** A type of the matrix, exact or, ending in {@code *}, a whole family ({@code gx.labelcredential.*}). */
    private static boolean typeMatches(String pattern, String typeName) {
        return pattern.endsWith("*")
                ? typeName.startsWith(pattern.substring(0, pattern.length() - 1))
                : pattern.equals(typeName);
    }

    /**
     * The grant action that decides who may put this power in an attestation, or null when no rule
     * covers it. A power is outside the tenant when its domain is not the tenant's power domain, and
     * always when it is a platform domain ({@code EUDISTACK}): a tenant named like one does not make the
     * platform administrator's power its own.
     */
    private String grantAction(AuthorizationMatrix matrix, Power granted, String powerDomain) {
        boolean outsideTenant = granted.domain() == null || !granted.domain().equalsIgnoreCase(powerDomain)
                || matrix.isPlatformDomain(granted.domain());
        for (ActionRule action : matrix.actions()) {
            if (outsideTenant && action.grantsOutsideTenant()) {
                return action.id();
            }
            if (!outsideTenant && action.grants() != null && action.grants().isGrantedBy(granted, powerDomain)) {
                return action.id();
            }
        }
        return null;
    }

    private static boolean hasPowerWithConflictingAlias(JsonNode payload) {
        JsonNode powers = payload != null ? payload.path("power") : null;
        if (powers == null || !powers.isArray()) {
            return false;
        }
        for (JsonNode item : powers) {
            if (Power.hasConflictingAlias(item)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The powers the attestation grants, each with the reading its consumers get. A power whose field and
     * {@code tmf_} alias differ has two readings: an issuance rejects it before this, a reissue once its
     * scope is decided, so neither goes ahead on the reading this gives.
     */
    private List<Power> grantedPowers(JsonNode payload) {
        JsonNode powers = payload != null ? payload.path("power") : null;
        if (powers == null || !powers.isArray()) {
            return List.of();
        }
        List<Power> granted = new ArrayList<>();
        for (JsonNode item : powers) {
            granted.add(reading(item));
        }
        return granted;
    }

    private Power reading(JsonNode item) {
        JsonNode action = field(item, ACTION);
        return new Power(action == null ? null : objectMapper.convertValue(action, Object.class),
                text(field(item, "domain")), text(field(item, "function")), text(field(item, "type")));
    }

    private static JsonNode field(JsonNode item, String name) {
        JsonNode plain = item.get(name);
        if (present(plain)) {
            return plain;
        }
        JsonNode alias = item.get("tmf_" + name);
        return present(alias) ? alias : null;
    }

    private static boolean present(JsonNode node) {
        return node != null && !node.isNull();
    }

    private static String text(JsonNode node) {
        if (node == null) {
            return null;
        }
        return node.isTextual() ? node.asText() : node.toString();
    }

    /** Returns the caller's scope on the action, or throws when the action is denied. */
    private Scope evaluate(ActionRule action, String actionId, RecognizedCaller recognized, Trace trace)
            throws LearIssuancePolicyException {
        if (action == null) {
            throw deny(trace, Reason.AUTHORIZATION_RULE_MISSING, "no rule for action " + actionId);
        }
        if (action.isWrite() && recognized.readOnly()) {
            throw deny(trace, Reason.PLATFORM_TENANT_READ_ONLY, "actions that write are not allowed from the platform tenant");
        }
        if (action.requiresPower() != null) {
            trace.with("powerEvaluated", action.requiresPower().toString());
            boolean held = recognized.caller().powers().stream()
                    .anyMatch(p -> action.requiresPower().isHeldBy(p, recognized.powerDomain()));
            if (!held) {
                throw deny(trace, reasonFor(actionId), "missing power " + action.requiresPower());
            }
        }
        Scope scope = action.scope().get(recognized.userType());
        if (scope == null || scope == Scope.DENY) {
            throw deny(trace, reasonFor(actionId), "action " + actionId + " not allowed for " + recognized.userType());
        }
        if (ISSUE_ON_BEHALF.equals(actionId) && scope != Scope.ANY_ORGANIZATION) {
            throw deny(trace, reasonFor(actionId), "action " + actionId + " needs scope on any organization");
        }
        return scope;
    }

    private static Reason reasonFor(String actionId) {
        return DENIAL_REASONS.getOrDefault(actionId, Reason.OPERATOR_LACKS_ONBOARDING);
    }

    /**
     * The first user type of the recognition order whose power the caller holds (FR-03). The powers are
     * compared with the tenant's power domain; the tenant stays what the caller acts on.
     */
    static RecognizedCaller recognize(AuthorizationMatrix matrix, Caller caller, String tenant,
                                      String configuredPowerDomain) {
        String powerDomain = powerDomainOf(matrix, tenant, configuredPowerDomain);
        for (String typeId : matrix.recognitionOrder()) {
            UserTypeRule rule = matrix.userTypes().get(typeId);
            List<AuthorizationMatrix.PowerPattern> patterns = rule.recognizedByOrEmpty();
            boolean recognized = patterns.isEmpty() || caller.powers().stream()
                    .anyMatch(power -> patterns.stream().anyMatch(pattern -> pattern.isHeldBy(power, powerDomain)));
            if (recognized) {
                boolean platformTenant = PLATFORM_TENANT.equals(tenant);
                boolean readOnly = rule.readOnlyInPlatformTenant() && platformTenant;
                return new RecognizedCaller(caller, tenant, powerDomain, typeId,
                        rule.actsAs() != null ? rule.actsAs() : typeId,
                        readOnly, rule.securityTrace() && !platformTenant);
            }
        }
        throw new IllegalStateException("Authorization matrix recognizes no user type (missing a catch-all type)");
    }

    /**
     * The domain the tenant's powers carry: the one the registry sets for it, or the tenant name when it
     * sets none. A platform domain ({@code EUDISTACK}) is never a tenant's: configured as one it is
     * ignored, or every holder of the platform's power would act as that tenant's administrator.
     */
    static String powerDomainOf(AuthorizationMatrix matrix, String tenant, String configuredPowerDomain) {
        if (configuredPowerDomain == null || configuredPowerDomain.isBlank()
                || configuredPowerDomain.equalsIgnoreCase(tenant)) {
            return tenant;
        }
        if (matrix.isPlatformDomain(configuredPowerDomain)) {
            log.warn("Ignoring power domain '{}' of tenant '{}': it is a platform domain; using the tenant name",
                    configuredPowerDomain, tenant);
            return tenant;
        }
        return configuredPowerDomain;
    }

    /** FR-13: the caller's power that gave it its user type, on which every scope decision rests. */
    private static String recognizingPower(AuthorizationMatrix matrix, RecognizedCaller recognized) {
        List<AuthorizationMatrix.PowerPattern> patterns = matrix.userTypes().get(recognized.userType()).recognizedByOrEmpty();
        return recognized.caller().powers().stream()
                .filter(power -> patterns.stream().anyMatch(pattern -> pattern.isHeldBy(power, recognized.powerDomain())))
                .findFirst()
                .map(power -> power.type() + " · " + power.domain() + " · " + power.function() + " · " + actionsOf(power))
                .orElse(null);
    }

    private static String actionsOf(Power power) {
        return power.action() instanceof List<?> actions
                ? String.join(",", actions.stream().map(String::valueOf).toList())
                : String.valueOf(power.action());
    }

    /** FR-02: the token must have been issued for the request's tenant, also for the platform administrator. */
    private void requireTenantMatch(Caller caller, String tenant, Trace trace) {
        String tokenTenant = caller.tokenTenant();
        if (tokenTenant == null || tokenTenant.isBlank() || !tokenTenant.equalsIgnoreCase(tenant)) {
            deny(trace, "tenant_mismatch");
            throw new TenantMismatchException("Token tenant '" + tokenTenant
                    + "' does not match tenant header '" + tenant + "'");
        }
    }

    /**
     * The tenant of the request, set from {@code X-Tenant} by the tenant filter (FR-01), with the power domain
     * the registry holds for it. Read here rather than in the filter: the platform SDK's filter only resolves the
     * tenant, and the power domain belongs to the decision, not to tenancy.
     */
    private Mono<RequestTenant> requestTenant() {
        return Mono.deferContextual(ctx -> {
            String tenant = ctx.getOrDefault(TENANT_DOMAIN_CONTEXT_KEY, null);
            if (tenant == null || tenant.isBlank()) {
                return Mono.error(new TenantMismatchException("Tenant context is required (missing X-Tenant header)"));
            }
            return tenantRegistryService.getPowerDomain(tenant)
                    .map(powerDomain -> new RequestTenant(tenant, powerDomain));
        });
    }

    /** The request's tenant and the power domain configured for it (the tenant name when unset). */
    private record RequestTenant(String tenant, String powerDomain) {
    }

    private LearIssuancePolicyException deny(Trace trace, Reason reason, String message) {
        deny(trace, reason.getCode());
        return new LearIssuancePolicyException(reason, "Authorization denied: " + message);
    }

    /**
     * Stages the {@code AuthorizationDecision} of the decision once it is taken, whichever way it went. The
     * event is best effort: a broken audit channel must not turn a decision into an error.
     */
    private <T> Mono<T> recorded(Trace trace, String resource, Mono<T> decision) {
        return decision
                .onErrorResume(error -> stageDecision(trace, resource).then(Mono.<T>error(error)))
                .flatMap(value -> stageDecision(trace, resource).thenReturn(value));
    }

    private Mono<Void> stageDecision(Trace trace, String resource) {
        return Mono.defer(() -> trace.toAuditEntry(resource)
                .map(auditTrail::stageBestEffort)
                .orElseGet(Mono::empty));
    }

    private void deny(Trace trace, String reason) {
        trace.denied(reason);
        try {
            auditService.auditFailure(EVENT_DENY, trace.actor(), reason, trace.details());
        } catch (RuntimeException e) {
            log.warn("Failed to audit authorization denial: {}", e.toString());
        }
    }

    private void permit(Trace trace) {
        try {
            auditService.auditSuccess(EVENT_PERMIT, trace.actor(), ACTION, trace.actionId, trace.details());
        } catch (RuntimeException e) {
            log.warn("Failed to audit authorization permit: {}", e.toString());
        }
    }

    /** What the trace of a decision says (FR-13): who, which power, on which resource, and the outcome. */
    private static final class Trace {
        private final Map<String, Object> details = new LinkedHashMap<>();
        private final Caller caller;
        private String actionId;
        private String deniedWith;

        Trace(String actionId, Caller caller, String tenant) {
            this.caller = caller;
            action(actionId);
            with("tenant", tenant);
            with("callerOrganization", caller.organizationIdentifier());
            with("callerCredentialType", caller.credentialType());
            with("callerTokenId", caller.tokenId());
            with("callerAttestationId", caller.attestationId());
        }

        Trace action(String id) {
            this.actionId = id;
            return with(ACTION, id);
        }

        Trace recognized(RecognizedCaller recognized, String recognizedByPower) {
            with("userType", recognized.userType());
            if (!recognized.tenant().equals(recognized.powerDomain())) {
                with("powerDomain", recognized.powerDomain());
            }
            with("recognizedByPower", recognizedByPower);
            with("actsAs", recognized.actsAs());
            return with("securityAction", recognized.securityAction());
        }

        /** What a refusal is called in the catalogue; empty for one that is not a decision by powers. */
        private static Optional<String> catalogueReasonOf(String code) {
            if ("tenant_mismatch".equals(code)) {
                return Optional.of(AuthorizationAuditEvents.REASON_TENANT_MISMATCH);
            }
            if (RESOURCE_OUT_OF_SCOPE.equals(code)) {
                return Optional.of(AuthorizationAuditEvents.REASON_OUT_OF_SCOPE);
            }
            if (Reason.PLATFORM_TENANT_READ_ONLY.getCode().equals(code)) {
                return Optional.of(AuthorizationAuditEvents.REASON_PLATFORM_TENANT_READ_ONLY);
            }
            if (POWER_ALIAS_CONFLICT.equals(code) || Reason.AUTHORIZATION_RULE_MISSING.getCode().equals(code)) {
                return Optional.empty();
            }
            return Optional.of(AuthorizationAuditEvents.REASON_POWER_MISSING);
        }

        void denied(String code) {
            this.deniedWith = code;
        }

        /**
         * The catalogue entry of the decision, or empty when it cannot be one: the caller was not recognized
         * (so the required user type is unknown), or the refusal was not about powers.
         */
        Optional<AuditEntry> toAuditEntry(String resource) {
            Object userType = details.get("userType");
            if (userType == null) {
                return Optional.empty();
            }
            Object target = details.getOrDefault(RESOURCE_ORGANIZATION, details.get("organization"));
            Decision decision = new Decision(actionId, text(details.get("powerEvaluated")), userType.toString(),
                    text(target));
            if (deniedWith == null) {
                return Optional.of(AuthorizationAuditEvents.permitted(resource, decision));
            }
            return catalogueReasonOf(deniedWith)
                    .map(reason -> AuthorizationAuditEvents.denied(resource, reason, decision));
        }

        private static String text(Object value) {
            return value == null ? null : value.toString();
        }

        Trace with(String key, Object value) {
            if (value != null) {
                details.put(key, value);
            }
            return this;
        }

        /**
         * Who acted, without personal data (conv-quality-security-gates §10.3): the attestation, or
         * the access token when the token does not carry the attestation id.
         */
        String actor() {
            if (caller.attestationId() != null) {
                return caller.attestationId();
            }
            return caller.tokenId() != null ? caller.tokenId() : caller.organizationIdentifier();
        }

        Map<String, Object> details() {
            return Collections.unmodifiableMap(new LinkedHashMap<>(details));
        }
    }
}
