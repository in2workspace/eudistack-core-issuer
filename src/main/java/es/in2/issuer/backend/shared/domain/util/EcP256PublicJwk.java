package es.in2.issuer.backend.shared.domain.util;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyType;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The one place a public JWK becomes the {@code cnf.jwk} of a signed credential, for both sources
 * of the holder key: the {@code holder_key} of a {@code direct} issuance request and the key a
 * wallet proves at the OID4VCI credential endpoint (EUD-254 AD-8; EUD-406 EC-03).
 *
 * <p>Allowlisted to exactly the key type and curve this issuer can verify and bind: ES256 is the
 * only algorithm conv-quality-security-gates.md §4.2/§6.1 approves, and {@link DidKeyDerivation}
 * only knows how to turn a P-256 point into a did:key (EUD-168 code-review, F2a). A symmetric or
 * private key is not a binding, it is a leaked secret (EUD-168 F1).
 *
 * <p>The returned map is built from the parsed key's own coordinates -- {@code kty}, {@code crv},
 * {@code x}, {@code y}, and nothing else -- rather than {@link JWK#toJSONObject()} (code-review D2):
 * Nimbus keeps every recognized member the sender added ({@code x5u}, {@code kid}, {@code alg},
 * {@code use}...), and an unvalidated {@code x5u} is a sender-chosen URL a verifier might
 * dereference, signed into the credential by this issuer.
 *
 * <p>The coordinates are re-encoded at the curve's fixed octet length (RFC 7518 §6.2.1.2,
 * code-review D1): Nimbus checks that {@code x}/{@code y} are a point on the curve, not that they
 * are encoded at that length, so a point with one extra leading zero byte passes Nimbus and then
 * breaks {@link DidKeyDerivation}'s 32-byte arithmetic into a random fallback identifier -- which
 * left the {@code mandatee.id} of the request in place next to a {@code cnf} of another key.
 */
public final class EcP256PublicJwk {

    private static final KeyType ALLOWED_KEY_TYPE = KeyType.EC;
    private static final Curve ALLOWED_EC_CURVE = Curve.P_256;
    // Real-world EC P-256 public JWKs are well under 1 KB; this only guards against a
    // pathologically large node reaching the parser before any of the checks run.
    private static final int MAX_JWK_JSON_BYTES = 8192;

    private EcP256PublicJwk() {
    }

    /** Why a candidate JWK was refused. The message names the rule broken, never key material. */
    public static final class RejectedJwkException extends IllegalArgumentException {
        RejectedJwkException(String reason) {
            super(reason);
        }
    }

    /**
     * Parses {@code json} and returns the canonical public JWK, or throws
     * {@link RejectedJwkException} for anything that is not an EC P-256 public key: private key
     * material, symmetric keys, any other key type or curve, malformed or oversized input.
     */
    public static Map<String, Object> canonicalize(String json) {
        if (json == null || json.getBytes(StandardCharsets.UTF_8).length > MAX_JWK_JSON_BYTES) {
            throw new RejectedJwkException("jwk exceeds the maximum allowed size");
        }
        JWK jwk;
        try {
            jwk = JWK.parse(json);
        } catch (ParseException _) {
            throw new RejectedJwkException("jwk is not a well-formed JWK");
        }
        if (jwk.isPrivate()) {
            throw new RejectedJwkException("jwk must not contain private key material");
        }
        if (!ALLOWED_KEY_TYPE.equals(jwk.getKeyType()) || !(jwk instanceof ECKey ecKey)
                || !ALLOWED_EC_CURVE.equals(ecKey.getCurve())) {
            throw new RejectedJwkException(
                    "unsupported jwk key type or curve, only EC '" + ALLOWED_EC_CURVE + "' is accepted");
        }

        int fieldSizeBits = ALLOWED_EC_CURVE.toECParameterSpec().getCurve().getField().getFieldSize();
        Map<String, Object> canonical = new LinkedHashMap<>();
        canonical.put("kty", ALLOWED_KEY_TYPE.getValue());
        canonical.put("crv", ALLOWED_EC_CURVE.getName());
        canonical.put("x", ECKey.encodeCoordinate(fieldSizeBits, ecKey.getX().decodeToBigInteger()).toString());
        canonical.put("y", ECKey.encodeCoordinate(fieldSizeBits, ecKey.getY().decodeToBigInteger()).toString());
        return canonical;
    }
}
