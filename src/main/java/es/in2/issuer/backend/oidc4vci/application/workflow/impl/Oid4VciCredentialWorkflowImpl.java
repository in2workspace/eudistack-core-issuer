package es.in2.issuer.backend.oidc4vci.application.workflow.impl;

import es.in2.issuer.backend.shared.domain.exception.*;
import es.in2.issuer.backend.shared.domain.model.dto.*;

import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.util.JSONObjectUtils;
import es.in2.issuer.backend.oidc4vci.application.workflow.Oid4VciCredentialWorkflow;
import es.in2.issuer.backend.oidc4vci.domain.exception.CredentialRequestDeniedException;
import es.in2.issuer.backend.oidc4vci.domain.exception.UnknownCredentialIdentifierException;
import es.in2.issuer.backend.oidc4vci.domain.model.CredentialIssuerMetadata;
import es.in2.issuer.backend.oidc4vci.domain.model.dto.CredentialRequest;
import es.in2.issuer.backend.oidc4vci.domain.model.dto.CredentialResponse;
import es.in2.issuer.backend.shared.application.workflow.CredentialSignerWorkflow;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.IssuanceAuditEvents;
import es.in2.issuer.backend.shared.domain.model.audit.IssuanceAuditEvents.Completion;
import es.in2.issuer.backend.shared.domain.model.audit.IssuanceAuditEvents.WalletInteraction;
import es.in2.issuer.backend.shared.domain.model.audit.IssuedAttributeNames;
import es.in2.issuer.backend.shared.domain.spi.IssuanceCompletionAuditPort;
import es.in2.issuer.backend.shared.domain.model.dto.credential.CredentialStatus;
import es.in2.issuer.backend.shared.domain.model.dto.credential.profile.CredentialProfile;
import es.in2.issuer.backend.shared.domain.model.entities.BindingInfo;
import es.in2.issuer.backend.shared.domain.model.entities.Issuance;
import es.in2.issuer.backend.shared.domain.model.enums.CredentialStatusEnum;
import es.in2.issuer.backend.shared.domain.service.CredentialIssuedLogger;
import es.in2.issuer.backend.shared.domain.service.CredentialIssuerMetadataService;
import es.in2.issuer.backend.shared.domain.service.HolderDidFallbackAuditor;
import es.in2.issuer.backend.shared.domain.service.IssuanceService;
import es.in2.issuer.backend.shared.domain.service.ProofValidationService;
import es.in2.issuer.backend.shared.domain.spi.AuditTrailPort;
import es.in2.issuer.backend.shared.domain.spi.TransientStore;
import es.in2.issuer.backend.shared.domain.util.DidKeyDerivation;
import es.in2.issuer.backend.shared.domain.util.EcP256PublicJwk;
import es.in2.issuer.backend.shared.domain.util.factory.GenericCredentialBuilder;
import es.in2.issuer.backend.shared.infrastructure.config.CredentialProfileRegistry;
import es.in2.issuer.backend.signing.domain.model.SigningFailureReason;
import es.in2.issuer.backend.signing.domain.util.SigningConfigScope;
import es.in2.issuer.backend.signing.domain.util.SigningFailureReasons;
import es.in2.issuer.backend.statuslist.application.StatusListWorkflow;
import es.in2.issuer.backend.statuslist.domain.model.StatusListFormat;
import es.in2.issuer.backend.statuslist.domain.model.StatusPurpose;
import io.micrometer.observation.annotation.Observed;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

import javax.naming.ConfigurationException;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static es.in2.issuer.backend.shared.domain.util.Constants.*;

@Slf4j
@Service
public class Oid4VciCredentialWorkflowImpl implements Oid4VciCredentialWorkflow {

    private static final String WALLET_PROTOCOL = "oid4vci";
    private static final String REASON_INVALID_PROOF = "InvalidProofOfPossession";
    private static final String REASON_STATUS_LIST_UNAVAILABLE = "StatusListUnavailable";
    private static final String REASON_SIGNING_FAILED = "SigningFailed";
    private static final String REASON_INVALID_CONFIGURATION = "InvalidConfiguration";

    private final CredentialSignerWorkflow credentialSignerWorkflow;
    private final ProofValidationService proofValidationService;
    private final IssuanceService issuanceService;
    private final CredentialIssuerMetadataService credentialIssuerMetadataService;
    private final GenericCredentialBuilder genericCredentialBuilder;
    private final CredentialProfileRegistry credentialProfileRegistry;
    private final StatusListWorkflow statusListWorkflow;
    private final TransientStore<String> enrichmentCacheStore;
    private final TransientStore<String> notificationCacheStore;
    private final CredentialIssuedLogger credentialIssuedLogger;
    private final HolderDidFallbackAuditor holderDidFallbackAuditor;
    private final AuditTrailPort auditTrail;
    private final IssuanceCompletionAuditPort issuanceCompletionRecorder;
    private final TransactionalOperator transactionalOperator;

    public Oid4VciCredentialWorkflowImpl(
            CredentialSignerWorkflow credentialSignerWorkflow,
            ProofValidationService proofValidationService,
            IssuanceService issuanceService,
            CredentialIssuerMetadataService credentialIssuerMetadataService,
            GenericCredentialBuilder genericCredentialBuilder,
            CredentialProfileRegistry credentialProfileRegistry,
            StatusListWorkflow statusListWorkflow,
            @Qualifier("enrichmentCacheStore") TransientStore<String> enrichmentCacheStore,
            @Qualifier("notificationCacheStore") TransientStore<String> notificationCacheStore,
            CredentialIssuedLogger credentialIssuedLogger,
            HolderDidFallbackAuditor holderDidFallbackAuditor,
            AuditTrailPort auditTrail,
            IssuanceCompletionAuditPort issuanceCompletionRecorder,
            TransactionalOperator transactionalOperator
    ) {
        this.credentialSignerWorkflow = credentialSignerWorkflow;
        this.proofValidationService = proofValidationService;
        this.issuanceService = issuanceService;
        this.credentialIssuerMetadataService = credentialIssuerMetadataService;
        this.genericCredentialBuilder = genericCredentialBuilder;
        this.credentialProfileRegistry = credentialProfileRegistry;
        this.statusListWorkflow = statusListWorkflow;
        this.enrichmentCacheStore = enrichmentCacheStore;
        this.notificationCacheStore = notificationCacheStore;
        this.credentialIssuedLogger = credentialIssuedLogger;
        this.holderDidFallbackAuditor = holderDidFallbackAuditor;
        this.auditTrail = auditTrail;
        this.issuanceCompletionRecorder = issuanceCompletionRecorder;
        this.transactionalOperator = transactionalOperator;
    }

    /**
     * OID4VCI credential issuance flow:
     * 1. Load issuance (verify DRAFT status)
     * 2. Validate proof if required → extract BindingInfo (cnf)
     * 3. Enrich credential in memory (bind issuer) — NOT persisted to DB
     * 4. Allocate status list entry (revocation) and inject credentialStatus
     * 5. Cache enriched dataSet for later persistence on credential_accepted
     * 6. Sign credential (builds JWT/SD-JWT payload with cnf, signs)
     * 7. Generate notification_id, cache mapping notificationId → issuanceId
     * 8. Return CredentialResponse with signed credential + notification_id
     *
     * Status stays DRAFT until wallet confirms via credential_accepted notification.
     */
    @Override
    @Observed(name = "oid4vci.generate-vc-response", contextualName = "oid4vci-generate-vc-response")
    public Mono<CredentialResponse> createCredentialResponse(
            String processId,
            CredentialRequest credentialRequest,
            AccessTokenContext accessTokenContext,
            String publicIssuerBaseUrl) {

        final String issuanceId = accessTokenContext.issuanceId();

        return Mono.defer(() -> {
            AtomicReference<String> configurationId =
                    new AtomicReference<>(knownRequestedConfigurationId(credentialRequest));

            return auditTrail.withCorrelationId(issuanceId, buildCredentialPipeline(
                            processId, credentialRequest, accessTokenContext, publicIssuerBaseUrl, issuanceId, configurationId))
                    .doOnSuccess(response -> {
                        if (response != null) {
                            credentialIssuedLogger.logIssued(configurationId.get());
                        }
                    })
                    .doOnError(e -> credentialIssuedLogger.logFailed(configurationId.get(), e));
        });
    }

    // Both request-level guards below short-circuit before the Issuance is even loaded; the
    // mismatch check in processIssuance needs the Issuance's own type, so it runs after.
    private Mono<CredentialResponse> buildCredentialPipeline(
            String processId,
            CredentialRequest credentialRequest,
            AccessTokenContext accessTokenContext,
            String publicIssuerBaseUrl,
            String issuanceId,
            AtomicReference<String> configurationId) {

        // OID4VCI 1.0 SS8.2: credential_identifier is the alternative addressing mode to
        // credential_configuration_id, used only when the Token Response returned
        // authorization_details with credential_identifiers - this Issuer only implements the
        // scope-based flow and never does, so any credential_identifier a client sends is
        // unrecognized by construction.
        String requestedCredentialIdentifier = credentialRequest != null ? credentialRequest.credentialIdentifier() : null;
        if (hasValue(requestedCredentialIdentifier)) {
            return Mono.error(new UnknownCredentialIdentifierException(
                    "Unknown credential_identifier: " + requestedCredentialIdentifier));
        }

        // A credential_configuration_id that isn't one of ours must be rejected outright, not
        // silently ignored in favor of whatever the Issuance record already says. The
        // knownRequestedConfigurationId helper computed the lookup above purely for logging
        // before this check existed - reuse its result here instead of querying the registry a
        // second time.
        String requestedConfigurationId = credentialRequest != null ? credentialRequest.credentialConfigurationId() : null;
        if (hasValue(requestedConfigurationId) && configurationId.get() == null) {
            return Mono.error(new UnknownCredentialConfigurationException(
                    "Unknown credential_configuration_id: " + requestedConfigurationId));
        }

        return issuanceService.getIssuanceById(issuanceId)
                .switchIfEmpty(Mono.error(new InvalidTokenException("Procedure not found: " + issuanceId)))
                .doOnNext(proc -> setConfigurationId(proc, configurationId))
                .flatMap(proc -> processIssuance(processId, credentialRequest, accessTokenContext, publicIssuerBaseUrl, issuanceId, requestedConfigurationId, proc));
    }

    private Mono<CredentialResponse> processIssuance(
            String processId,
            CredentialRequest credentialRequest,
            AccessTokenContext accessTokenContext,
            String publicIssuerBaseUrl,
            String issuanceId,
            String requestedConfigurationId,
            Issuance proc) {

        if (isMismatchedConfigurationId(requestedConfigurationId, proc)) {
            return Mono.error(new UnknownCredentialConfigurationException(
                    "Unsupported credential_configuration_id for this issuance: " + requestedConfigurationId));
        }
        return validateProcedureState(proc)
                .then(credentialIssuerMetadataService.getCredentialIssuerMetadata(publicIssuerBaseUrl))
                .flatMap(metadata -> {
                    log.info("[{}] Processing credential request: issuanceId={}, type={}, format={}",
                            processId, issuanceId, proc.getCredentialType(), proc.getCredentialFormat());

                    return auditTrail.stageOnError(validateAndDetermineBindingInfo(proc, metadata, credentialRequest),
                                    error -> proofRefusal(error, proc))
                            .defaultIfEmpty(new BindingInfo(null, null))
                            .flatMap(bindingInfo -> enrichAndSign(processId, proc, bindingInfo, accessTokenContext.rawToken(), publicIssuerBaseUrl));
                });
    }

    // credential_configuration_id is a valid, registered configuration (the caller already
    // ruled out "unknown") but doesn't match what this Issuance/token was actually authorized
    // for - e.g. requesting PID with a LEAR Employee token. A well-behaved wallet never
    // triggers this: the credential offer service always advertises exactly the Issuance's own
    // credential type in the offer.
    private boolean isMismatchedConfigurationId(String requestedConfigurationId, Issuance proc) {
        return hasValue(requestedConfigurationId)
                && hasValue(proc.getCredentialType())
                && !requestedConfigurationId.equals(proc.getCredentialType());
    }

    private boolean hasValue(String value) {
        return value != null && !value.isBlank();
    }

    private String knownRequestedConfigurationId(CredentialRequest credentialRequest) {
        String requested = credentialRequest != null ? credentialRequest.credentialConfigurationId() : null;
        if (requested == null || requested.isBlank()
                || credentialProfileRegistry.getByConfigurationId(requested) == null) {
            return null;
        }
        return requested;
    }

    private void setConfigurationId(Issuance proc, AtomicReference<String> configurationId) {
        if (proc.getCredentialType() != null && !proc.getCredentialType().isBlank()) {
            configurationId.set(proc.getCredentialType());
        }
    }

    // OID4VCI 1.0 Final §8.3 gives the Credential Endpoint two success codes and no notion of a
    // one-shot access token: while the token lives, a repeated request for the Credential it
    // authorizes has to be served. Restricting issuance to DRAFT made every request after the
    // Wallet's credential_accepted notification fail, because that notification moves the
    // Issuance to ISSUED and then VALID — the OIDF conformance suite hits exactly this
    // (LOG-0302 / LOG-0348, EnsureHttpStatusCodeIsAnyOf 200/202, got 400).
    //
    // Re-issuing is safe: the status list allocation is keyed by issuanceId and returns the
    // index already reserved, and bindIssuer overwrites the issuer field rather than appending,
    // so running it over the dataset persisted at credential_accepted is idempotent.
    private static final Set<CredentialStatusEnum> ISSUABLE_STATUSES =
            EnumSet.of(CredentialStatusEnum.DRAFT, CredentialStatusEnum.ISSUED, CredentialStatusEnum.VALID);

    private Mono<Void> validateProcedureState(Issuance proc) {
        if (!ISSUABLE_STATUSES.contains(proc.getCredentialStatus())) {
            // Withdrawn, revoked, expired or archived: the credential is dead, and no retry can
            // revive it — which is precisely what credential_request_denied means.
            return Mono.error(new CredentialRequestDeniedException(
                    "Issuance is no longer issuable: " + proc.getCredentialStatus()));
        }
        return Mono.empty();
    }

    /**
     * The key proof is the only source of the holder key at this endpoint (EUD-254 AD-8): a type that
     * writes cnf declares {@code proof_types_supported}, so the proof is required and checked before
     * this point. A {@code holder_cnf} left on a row from before AD-10 is ignored. Empty for an
     * unbound type.
     */
    private static Map<String, Object> resolveCnf(BindingInfo bindingInfo) {
        Map<String, Object> fromProof = bindingInfo.cnf();
        return fromProof != null ? fromProof : Map.of();
    }

    /**
     * The proof supplies the holder DID whenever its key is a did:key. A proof that carries a bare jwk
     * leaves only that jwk, the cnf of {@code resolveCnf}: deriving the did:key from it (delegated to
     * {@link HolderDidFallbackAuditor}, shared with {@code IssuanceWorkflowImpl}'s direct leg) is what
     * makes {@code cnf} and {@code mandatee.id} agree on the same key pair (F2). Either way the
     * {@code mandatee.id} of the request is overwritten (EUD-406 EC-03): a jwk proof always yields a
     * did:key here, since {@code buildFromJwk} refuses one that does not.
     */
    private String resolveHolderDid(String processId, String issuanceId, BindingInfo bindingInfo, Map<String, Object> cnf) {
        String fromProof = bindingInfo.subjectId();
        if (fromProof != null) {
            return fromProof.startsWith("did:") ? fromProof : null;
        }
        return holderDidFallbackAuditor.deriveFromJwkCnf(processId, issuanceId, cnf);
    }

    private Mono<CredentialResponse> enrichAndSign(
            String processId,
            Issuance proc,
            BindingInfo bindingInfo,
            String rawToken,
            String publicIssuerBaseUrl) {

        String issuanceId = proc.getIssuanceId().toString();
        String credentialType = proc.getCredentialType();
        String email = proc.getEmail();
        // Read before the delivery attempt is stamped on the issuance below.
        boolean firstDelivery = isFirstDelivery(proc);

        CredentialProfile profile = credentialProfileRegistry.getByConfigurationId(credentialType);
        if (profile == null) {
            return Mono.error(new FormatUnsupportedException("No profile for credential type: " + credentialType));
        }

        // The profile is the authority on the format, not the stored issuance row: the wallet asked
        // by credential_configuration_id and the Credential Issuer Metadata advertises
        // profile.format() for it, so that is what has to come back. A row written before the
        // profile carried a format (or before the profile was switched to dc+sd-jwt) leaves
        // credential_format NULL or jwt_vc_json, and honouring it silently downgrades the whole
        // chain: BITSTRING_VC instead of TOKEN_JWT for the status list, and a W3C
        // `credentialStatus` object instead of `status.status_list` inside an SD-JWT VC.
        String credentialFormat = firstNonBlank(profile.format(), proc.getCredentialFormat(), JWT_VC_JSON);
        if (proc.getCredentialFormat() != null && !credentialFormat.equals(proc.getCredentialFormat())) {
            log.warn(
                    "[{}] issuanceId={} configurationId={} stored credential_format={} differs from the profile's {}; issuing as {}",
                    processId, issuanceId, credentialType, proc.getCredentialFormat(), profile.format(), credentialFormat
            );
        }

        Map<String, Object> cnf = resolveCnf(bindingInfo);
        String token = BEARER_PREFIX + rawToken;
        StatusListFormat statusFormat = DC_SD_JWT.equals(credentialFormat)
                ? StatusListFormat.TOKEN_JWT : StatusListFormat.BITSTRING_VC;

        // Which stage failed, for the audit entry: the status list and the signature are the two the catalogue names.
        AtomicReference<String> failedStage = new AtomicReference<>();

        // Steps 1 to 4 use one signing configuration: if it changes between bindIssuer and the
        // signature, the scope runs them again. That is safe: bindIssuer starts again from the persisted
        // dataSet, the status list entry is keyed by issuanceId (see ISSUABLE_STATUSES), and step 3 overwrites
        // the dataSet cached by the first run, which carried the old certificate's issuer.
        // Step 1: Bind issuer to the credential dataSet (in memory, NOT persisted)
        Mono<CredentialResponse> pipeline = SigningConfigScope.run(() -> genericCredentialBuilder
                .bindIssuer(profile, proc.getCredentialDataSet(), issuanceId, email)
                .map(enrichedDataSet -> {
                    // Inject the holder DID of the proof into mandatee.id: its did:key subject, or one
                    // derived from the jwk of the proof (F2, S2). Either way, cnf.jwk and mandatee.id
                    // end up naming the same key pair.
                    String holderDid = resolveHolderDid(processId, issuanceId, bindingInfo, cnf);
                    return holderDid != null
                            ? genericCredentialBuilder.bindHolderDid(enrichedDataSet, holderDid)
                            : enrichedDataSet;
                })
                // Step 2: Allocate status list entry and inject credentialStatus
                .flatMap(enrichedDataSet -> statusListWorkflow.allocateEntry(StatusPurpose.REVOCATION, statusFormat, issuanceId, token, publicIssuerBaseUrl)
                        .doOnError(error -> failedStage.set(REASON_STATUS_LIST_UNAVAILABLE))
                        .map(entry -> {
                            CredentialStatus status = CredentialStatus.fromStatusListEntry(entry);
                            return genericCredentialBuilder.injectCredentialStatus(
                                    enrichedDataSet, status, credentialFormat);
                        })
                )
                .flatMap(enrichedWithStatus ->
                        // Step 3: Cache enriched dataSet for later persistence on credential_accepted
                        enrichmentCacheStore.add(issuanceId, enrichedWithStatus)
                                // Step 4: Sign using enriched data directly (no DB read)
                                .then(credentialSignerWorkflow.signCredential(
                                                token, enrichedWithStatus, credentialType,
                                                credentialFormat, cnf, issuanceId, email)
                                        .doOnError(error -> failedStage.set(
                                                SigningFailureReasons.of(error) == SigningFailureReason.NO_CONFIGURATION
                                                        ? REASON_INVALID_CONFIGURATION : REASON_SIGNING_FAILED)))
                ))
                .flatMap(signedCredential -> {
                    // Step 5: Generate notification_id and cache mapping
                    String notificationId = UUID.randomUUID().toString();
                    return notificationCacheStore.add(notificationId, issuanceId)
                            // Step 5b: Mark delivery attempt timestamp for timeout detection
                            // IssuanceCompleted commits with the write that marks the delivery (RQ-01, EC-10): a
                            // failed outbox insert rolls the write back and the credential is not handed out.
                            .then(transactionalOperator.transactional(issuanceService.getIssuanceById(issuanceId)
                                    .flatMap(issuance -> {
                                        issuance.setDeliveryAttemptedAt(Instant.now());
                                        return issuanceService.updateIssuance(issuance);
                                    })
                                    .then(Mono.defer(() -> firstDelivery
                                            ? recordCompletion(proc, credentialFormat, signedCredential)
                                            : Mono.<Void>empty()))))
                            .thenReturn(CredentialResponse.builder()
                                    .credentials(List.of(CredentialResponse.Credential.builder()
                                            .credential(signedCredential)
                                            .build()))
                                    .notificationId(notificationId)
                                    .build());
                })
                .doOnSuccess(resp -> log.info("[{}] Credential signed successfully for issuanceId={}", processId, issuanceId));

        return auditTrail.stageOnError(pipeline, error -> Optional.ofNullable(failedStage.get())
                .map(reason -> IssuanceAuditEvents.attemptFailed(issuanceId, reason, credentialType,
                        deliveryMethodOf(proc), holderOf(proc))));
    }

    private static boolean isFirstDelivery(Issuance proc) {
        return proc.getCredentialStatus() == CredentialStatusEnum.DRAFT && proc.getDeliveryAttemptedAt() == null;
    }

    /**
     * The credential leaves the Issuer here, without waiting for the wallet's notification. Only its first
     * delivery is reported: a request served again, before or after the wallet accepted it, is not a new
     * issuance. Two first requests racing each other may still both report.
     */
    private Mono<Void> recordCompletion(Issuance proc, String credentialFormat, String signedCredential) {
        return issuanceCompletionRecorder.recordCompletion(proc.getIssuanceId().toString(),
                new Completion(proc.getCredentialType(), deliveryMethodOf(proc), holderOf(proc),
                        IssuedAttributeNames.of(proc.getCredentialDataSet()),
                        IssuanceAuditEvents.instantOf(proc.getValidFrom()), IssuanceAuditEvents.instantOf(proc.getValidUntil()),
                        new WalletInteraction(WALLET_PROTOCOL, proc.getGrantType(), credentialFormat)),
                signedCredential);
    }

    /** A key proof the Issuer cannot accept is the only refusal of the credential request with its own reason. */
    private Optional<AuditEntry> proofRefusal(Throwable error, Issuance proc) {
        if (!(error instanceof InvalidOrMissingProofException || error instanceof ProofValidationException)) {
            return Optional.empty();
        }
        return Optional.of(IssuanceAuditEvents.attemptFailed(proc.getIssuanceId().toString(), REASON_INVALID_PROOF,
                proc.getCredentialType(), deliveryMethodOf(proc), holderOf(proc)));
    }

    private static String deliveryMethodOf(Issuance proc) {
        return proc.getDelivery() == null ? null : IssuanceAuditEvents.deliveryMethodOf(proc.getDelivery());
    }

    private static IssuanceAuditEvents.Holder holderOf(Issuance proc) {
        return IssuanceAuditEvents.Holder.ofAttestation(proc.getSubject(), proc.getEmail(), proc.getCredentialDataSet());
    }

    private static String firstNonBlank(String... candidates) {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isBlank()) {
                return candidate;
            }
        }
        return null;
    }

    // --- Proof validation logic (kept from existing implementation) ---

    private Mono<BindingInfo> validateAndDetermineBindingInfo(
            Issuance issuance,
            CredentialIssuerMetadata metadata,
            CredentialRequest credentialRequest) {

        return resolveConfigurationId(issuance)
                .flatMap(configId -> findIssuerConfig(metadata, configId)
                        .flatMap(cfg -> evaluateCryptographicBinding(cfg, configId, metadata, credentialRequest))
                );
    }

    private Mono<String> resolveConfigurationId(Issuance issuance) {
        String configId = issuance.getCredentialType();
        if (configId == null || configId.isBlank()) {
            return Mono.error(new FormatUnsupportedException("Missing credential type in issuance"));
        }
        return Mono.just(configId);
    }

    private Mono<CredentialIssuerMetadata.CredentialConfiguration> findIssuerConfig(
            CredentialIssuerMetadata metadata, String configId) {
        return Mono.justOrEmpty(metadata.credentialConfigurationsSupported().get(configId))
                .switchIfEmpty(Mono.error(new FormatUnsupportedException(
                        "No configuration for configId: " + configId)));
    }

    private Mono<BindingInfo> evaluateCryptographicBinding(
            CredentialIssuerMetadata.CredentialConfiguration cfg,
            String credentialType,
            CredentialIssuerMetadata metadata,
            CredentialRequest credentialRequest) {

        // proof_types_supported, not cryptographic_binding_methods_supported (ADR-110): the former is
        // what obliges the wallet to send a proof -- OID4VCI 1.0 §8.2.6 makes `proofs` REQUIRED in the
        // Credential Request exactly when it is present. The latter describes how key material is
        // represented and is OPTIONAL, so reading it as a requirement confused format with obligation.
        // Deciding here on the same field the issuance path uses means the two cannot drift apart.
        var proofTypes = cfg.proofTypesSupported();
        boolean needsProof = proofTypes != null && !proofTypes.isEmpty();
        log.info("Binding requirement for {}: needsProof={}", credentialType, needsProof);

        if (!needsProof) {
            return Mono.empty();
        }

        Set<String> proofSigningAlgs = resolveProofSigningAlgorithms(cfg);
        String jwtProof = extractFirstJwtProof(credentialRequest);
        String expectedAudience = metadata.credentialIssuer();

        return validateProofAndExtractBindingInfo(jwtProof, proofSigningAlgs, expectedAudience, credentialType);
    }

    private Set<String> resolveProofSigningAlgorithms(CredentialIssuerMetadata.CredentialConfiguration cfg) {
        var proofTypes = cfg.proofTypesSupported();
        var jwtProofConfig = (proofTypes != null) ? proofTypes.get("jwt") : null;
        return (jwtProofConfig != null) ? jwtProofConfig.proofSigningAlgValuesSupported() : null;
    }

    // OID4VCI 1.0 Final §8.2 sends "proofs" (plural, batch-capable); older clients -
    // e.g. our own Wallet PWA, not yet migrated - still send "proof" (singular).
    // Prefer proofs when present, falling back to proof for backward compatibility.
    private String extractFirstJwtProof(CredentialRequest credentialRequest) {
        if (credentialRequest.proofs() != null
                && credentialRequest.proofs().jwt() != null
                && !credentialRequest.proofs().jwt().isEmpty()) {
            return credentialRequest.proofs().jwt().get(0);
        }
        return credentialRequest.proof() != null ? credentialRequest.proof().jwt() : null;
    }

    private Mono<BindingInfo> validateProofAndExtractBindingInfo(
            String jwtProof,
            Set<String> proofSigningAlgs,
            String expectedAudience,
            String credentialType) {

        if (proofSigningAlgs == null || proofSigningAlgs.isEmpty()) {
            return Mono.error(new ConfigurationException(
                    "No proof_signing_alg_values_supported for credential type " + credentialType));
        }

        if (jwtProof == null) {
            return Mono.error(new InvalidOrMissingProofException(
                    "Missing proof for type " + credentialType));
        }

        return proofValidationService.verifyProof(jwtProof, proofSigningAlgs, expectedAudience)
                .flatMap(valid -> {
                    if (!Boolean.TRUE.equals(valid)) {
                        return Mono.error(new InvalidOrMissingProofException("Invalid proof"));
                    }
                    return extractBindingInfoFromJwtProof(jwtProof);
                });
    }

    private Mono<BindingInfo> extractBindingInfoFromJwtProof(String jwtProof) {
        return Mono.fromCallable(() -> {
            JWSObject jws = JWSObject.parse(jwtProof);
            var header = jws.getHeader().toJSONObject();

            Object kid = header.get("kid");
            Object jwk = header.get("jwk");
            Object x5c = header.get("x5c");

            int count = (kid != null ? 1 : 0) + (jwk != null ? 1 : 0) + (x5c != null ? 1 : 0);
            if (count != 1) {
                throw new ProofValidationException("Expected exactly one of kid/jwk/x5c in proof header");
            }

            if (kid != null) {
                return buildFromKid(kid);
            } else if (x5c != null) {
                throw new ProofValidationException("x5c not supported yet");
            } else if (jwk != null) {
                return buildFromJwk(jwk);
            }

            throw new ProofValidationException("No key material found in proof header");
        });
    }

    private BindingInfo buildFromKid(Object kid) {
        String kidStr = kid.toString();
        String subjectId = kidStr.contains("#") ? kidStr.split("#")[0] : kidStr;
        log.info("Binding from proof: cnfType=kid, subjectId={}", subjectId);
        return new BindingInfo(subjectId, Map.of("kid", kidStr));
    }

    /**
     * The key a wallet proves becomes {@code cnf.jwk} in the same canonical form as a {@code direct}
     * request's {@code holder_key} (EUD-406 EC-03): an EC P-256 public key, coordinates at their
     * fixed length, no other member. Anything else is {@code invalid_proof}. A did:key that cannot
     * be derived from it fails closed too: a random fallback subject would leave the
     * {@code mandatee.id} of the request next to the wallet's {@code cnf}.
     */
    @SuppressWarnings("unchecked")
    private BindingInfo buildFromJwk(Object jwk) throws ProofValidationException {
        if (!(jwk instanceof Map<?, ?> jwkMap)) {
            throw new ProofValidationException("jwk must be a JSON object");
        }
        Map<String, Object> canonical;
        try {
            canonical = EcP256PublicJwk.canonicalize(JSONObjectUtils.toJSONString((Map<String, ?>) jwkMap));
        } catch (EcP256PublicJwk.RejectedJwkException e) {
            throw new ProofValidationException("invalid proof jwk: " + e.getMessage());
        }
        String subjectId = DidKeyDerivation.deriveDidKeyFromJwk(canonical);
        if (!subjectId.startsWith("did:")) {
            throw new ProofValidationException("invalid proof jwk: no did:key can be derived from it");
        }
        log.info("Binding from proof: cnfType=jwk, subjectId={}", subjectId);
        return new BindingInfo(subjectId, Map.of("jwk", canonical));
    }

}
