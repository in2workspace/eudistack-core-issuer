package es.in2.issuer.backend.issuance.domain.model;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.issuer.backend.issuance.domain.exception.InvalidHolderKeyException;
import es.in2.issuer.backend.shared.domain.util.EcP256PublicJwk;

import java.util.Map;
import java.util.Objects;

public record HolderKey(Map<String, Object> cnf) {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    public HolderKey {
        Objects.requireNonNull(cnf, "cnf");
    }

    /**
     * Parses the {@code holder_key} of an issuance request: the public JWK itself ({@code kty},
     * {@code crv}, {@code x}, {@code y}), with no envelope (EUD-254 contract, design AD-7). The
     * former {@code {"jwk": {...}}} envelope is no longer accepted: it is not a JWK, so it is
     * rejected like any other malformed key. The returned {@code cnf} is the RFC 7800 confirmation
     * claim, {@code {"jwk": {...}}}, as the credential carries it. It is never stored (EUD-254 AD-10).
     *
     * <p>{@code kid}/{@code x5c} are RFC 7800 confirmation forms this issuer never accepts here:
     * they carry no key material this path can verify without a wallet, and the OID4VCI key-proof
     * path builds its own {@code BindingInfo} in {@code Oid4VciCredentialWorkflowImpl} and never
     * calls this class (code-review F1a, D3).
     */
    public static HolderKey fromRequest(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            throw new InvalidHolderKeyException(
                    "invalid holder_key: it is required for this credential type with the direct delivery "
                            + "mode, the only source of the holder key there is");
        }
        return new HolderKey(Map.of("jwk", validateAndCanonicalizeJwk(node)));
    }

    /**
     * Rejects anything that is not an EC P-256 public key and returns its canonical form, through
     * {@link EcP256PublicJwk}: the same rules the OID4VCI key-proof path applies to the key a wallet
     * proves (EUD-406 EC-03), so both sources of the holder key give the same {@code cnf.jwk}.
     */
    private static Map<String, Object> validateAndCanonicalizeJwk(JsonNode value) {
        if (!value.isObject() || value.isEmpty()) {
            throw new InvalidHolderKeyException("invalid holder_key: jwk must be a non-empty JSON object");
        }
        String json;
        try {
            json = OBJECT_MAPPER.writeValueAsString(value);
        } catch (Exception _) {
            throw new InvalidHolderKeyException("invalid holder_key: jwk could not be read");
        }
        try {
            return EcP256PublicJwk.canonicalize(json);
        } catch (EcP256PublicJwk.RejectedJwkException e) {
            throw new InvalidHolderKeyException("invalid holder_key: " + e.getMessage());
        }
    }
}
