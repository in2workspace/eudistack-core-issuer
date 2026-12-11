package es.in2.issuer.backend.statuslist.domain.audit;

import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEventType;
import es.in2.issuer.backend.shared.domain.model.audit.IssuanceAuditEvents;
import es.in2.issuer.backend.shared.domain.model.audit.IssuanceAuditEvents.Holder;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Builds the {@code Revocation} entry of a revocation. There is one per request, with its final result:
 * the revocation is applied, or it is refused with a reason of the catalogue. A reason is only sent when
 * the revocation was asked for (origin {@code Request}), and then the catalogue requires it: a request that
 * came without one carries {@link #REASON_NOT_PROVIDED}. A revocation caused by a wallet notification has
 * none, and the holder is left out when the process could not be resolved.
 */
public final class RevocationAuditEvents {

    /** What triggered the revocation, as the catalogue's {@code revocation_origin}. */
    public enum Origin {
        REQUEST("Request"),
        WALLET_NOTIFICATION("WalletNotification");

        private final String catalogValue;

        Origin(String catalogValue) {
            this.catalogValue = catalogValue;
        }
    }

    /** Longest {@code revocation_reason} the catalogue accepts. */
    public static final int MAX_REASON_LENGTH = 280;

    /** The {@code revocation_reason} of a requested revocation that came without one (EUD-247 AD-2). */
    public static final String REASON_NOT_PROVIDED = "not-provided";

    /**
     * A compact JWS or JWE typed into the free-text reason. The audit starter rejects such a value and the
     * revocation would roll back with its event, so it is replaced before the event is built.
     */
    private static final Pattern JWT_SHAPED =
            Pattern.compile("(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*");
    private static final String REDACTED = "[redacted]";

    /** Unicode format characters (category Cf): invisible, they make the reason read differently from what it holds. */
    private static final Pattern INVISIBLE_FORMAT_CHARACTERS = Pattern.compile("\\p{Cf}");

    private RevocationAuditEvents() {
    }

    public static AuditEntry applied(String issuanceId, Origin origin, String reason, Holder holder) {
        return AuditEntry.success(AuditEventType.REVOCATION, IssuanceAuditEvents.resourceOf(issuanceId),
                details(origin, reason, holder));
    }

    public static AuditEntry refused(String issuanceId, Origin origin, String catalogReason, String reason,
                                     Holder holder) {
        return AuditEntry.forReason(AuditEventType.REVOCATION, IssuanceAuditEvents.resourceOf(issuanceId),
                catalogReason, details(origin, reason, holder));
    }

    private static Map<String, Object> details(Origin origin, String reason, Holder holder) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("revocation_origin", origin.catalogValue);
        details.put("revocation_reason", origin == Origin.REQUEST ? limited(reason) : null);
        details.put("holder", holder == null ? null : holder.toDetails());
        return details;
    }

    private static String limited(String reason) {
        if (reason == null) {
            return REASON_NOT_PROVIDED;
        }
        // Format characters (zero-width, bidirectional controls...) go first: left in place, one inside a token
        // would hide it from JWT_SHAPED. They are removed, not replaced, so the text around them stays whole.
        String visible = INVISIBLE_FORMAT_CHARACTERS.matcher(reason).replaceAll("");
        String withoutControlCharacters = JWT_SHAPED.matcher(visible.replaceAll("\\p{Cntrl}", " ")).replaceAll(REDACTED).strip();
        if (withoutControlCharacters.isEmpty()) {
            return REASON_NOT_PROVIDED;
        }
        // The limit counts code points, like the validation of the request, so a pair of surrogates is never cut.
        return withoutControlCharacters.codePointCount(0, withoutControlCharacters.length()) > MAX_REASON_LENGTH
                ? withoutControlCharacters.substring(0, withoutControlCharacters.offsetByCodePoints(0, MAX_REASON_LENGTH))
                : withoutControlCharacters;
    }
}
