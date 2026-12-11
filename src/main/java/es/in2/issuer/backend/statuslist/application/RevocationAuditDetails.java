package es.in2.issuer.backend.statuslist.application;

import es.in2.issuer.backend.statuslist.domain.audit.RevocationAuditEvents;
import es.in2.issuer.backend.statuslist.domain.util.LogSanitizer;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Builds the details of the revocation lines of the {@code AUDIT} application log, written by
 * {@link RevocationWorkflow} and {@link HandleRevocationInstructionWorkflow}. Single point of redaction
 * for them, under rule SEC-23 of the security convention: application logs never carry personal data,
 * and when in doubt nothing is written. It never accepts an {@code Issuance} or a raw exception, only
 * identifiers that are safe to log, so a token or the attestation can't leak in.
 * The reason is free text an operator may fill with a name or a document number, so its text is never
 * written here: only whether one came ({@code reasonProvided}) and its length ({@code reasonLength}).
 * The reason and the holder go only to the {@code Revocation} event of the encrypted audit trail
 * ({@link RevocationAuditEvents}).
 */
public final class RevocationAuditDetails {

    public static final int MAX_REASON_LENGTH = 280;
    public static final String ACTION_REVOKE = "REVOKE";
    public static final String RESOURCE_TYPE_CREDENTIAL = "Credential";

    /** Default truncation budget for third-party values sanitized only for a log line
     *  or audit detail (not a dedicated field like {@code reason}, which uses its own
     *  {@link #MAX_REASON_LENGTH}). */
    public static final int MAX_LOG_VALUE_LENGTH = LogSanitizer.MAX_VALUE_LENGTH;

    /** Marker substituted for {@code declaredTenant} when it fails {@link #TENANT_NAME_PATTERN}
     *  (F15, EUD-225 {@code /verify}) — the raw value never reaches the audit detail map;
     *  {@code declaredTenantSha256} preserves forensic correlation instead. */
    public static final String DECLARED_TENANT_NON_CONFORMING_MARKER = "non-conforming";

    /** Kept for the callers of the revocation-instruction queue: the definition lives in {@link LogSanitizer}. */
    public static final Pattern FORBIDDEN_LOG_CHARS = LogSanitizer.FORBIDDEN_LOG_CHARS;

    // Same criterion as TenantDomainWebFilter's tenant name pattern, bounded to a
    // reasonable length -- a legitimate tenant identifier already has to satisfy this, so
    // a non-conforming declaredTenant is itself evidence of a forged/malformed value (F15).
    private static final Pattern TENANT_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");

    private RevocationAuditDetails() {
    }

    public static Map<String, Object> toDetailsMap(
            String actor,
            String organizationId,
            String issuanceId,
            String reason,
            String outcome,
            String errorType
    ) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("actor", actor != null ? actor : "unknown");
        details.put("organizationId", organizationId != null ? organizationId : "");
        details.put("resourceType", RESOURCE_TYPE_CREDENTIAL);
        details.put("resourceId", issuanceId);
        details.put("action", ACTION_REVOKE);
        details.put("outcome", outcome);
        int reasonLength = reasonLength(reason);
        details.put("reasonProvided", reasonLength > 0);
        details.put("reasonLength", reasonLength);
        if (errorType != null && !errorType.isBlank()) {
            details.put("errorType", errorType);
        }
        return Map.copyOf(details);
    }

    /**
     * Code points of the reason once sanitized and cut to {@link #MAX_REASON_LENGTH}; {@code 0} when
     * there is none or nothing is left after sanitizing.
     */
    static int reasonLength(String reason) {
        String sanitized = sanitize(reason, MAX_REASON_LENGTH);
        if (sanitized == null || sanitized.isBlank()) {
            return 0;
        }
        return sanitized.codePointCount(0, sanitized.length());
    }

    /** See {@link LogSanitizer#sanitize}. */
    public static String sanitize(String value, int maxLength) {
        return LogSanitizer.sanitize(value, maxLength);
    }

    /** See {@link LogSanitizer#quoteIfNeeded}: for the plain log lines of {@link RevocationWorkflow}. */
    public static String quoteIfNeeded(String value, int maxLength) {
        return LogSanitizer.quoteIfNeeded(value, maxLength);
    }

    /**
     * F15 (EUD-225 {@code /verify}): {@link #sanitize(String, int)} alone (control-char
     * stripping) does not stop a {@code declaredTenant} containing spaces/{@code =} from
     * forging extra {@code key=value} fields inside a real audit line once it reaches
     * {@code AuditServiceImpl.formatDetails} — that sink now also quotes/escapes, but
     * {@code declaredTenant} specifically gets a stricter treatment here: a legitimate
     * tenant identifier already has to satisfy {@link #TENANT_NAME_PATTERN} (same
     * criterion as {@code TenantDomainWebFilter}), so a value that doesn't is itself
     * evidence of tampering and is never placed in the audit detail map verbatim — a
     * fixed marker plus a SHA-256 digest of the original value preserve forensic
     * correlation (the same forged input always hashes the same way) without the audit
     * detail ever acquiring field syntax.
     */
    public static Map<String, Object> declaredTenantAuditFields(String declaredTenant) {
        if (declaredTenant != null && TENANT_NAME_PATTERN.matcher(declaredTenant).matches()) {
            return Map.of("declaredTenant", declaredTenant);
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("declaredTenant", DECLARED_TENANT_NON_CONFORMING_MARKER);
        fields.put("declaredTenantSha256", sha256Hex(declaredTenant));
        return fields;
    }

    private static String sha256Hex(String value) {
        if (value == null) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is a mandatory JCE algorithm on every JDK distribution the platform
            // targets -- this is not a real runtime path, only a compiler-required catch.
            throw new IllegalStateException("SHA-256 MessageDigest unavailable", e);
        }
    }
}
