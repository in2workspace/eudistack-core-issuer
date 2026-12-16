package es.in2.issuer.backend.shared.domain.util;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** EUD-406 EC-03: one canonical form for the holder key, from a request or from a key proof. */
class EcP256PublicJwkTest {

    @Test
    void canonicalize_keepsOnlyTheFourMembersOfAnEcP256PublicKey() throws Exception {
        ECKey key = new ECKeyGenerator(Curve.P_256).keyID("wallet-kid").generate();
        Map<String, Object> sent = new HashMap<>(key.toPublicJWK().toJSONObject());
        sent.put("alg", "ES256");
        sent.put("use", "sig");
        sent.put("x5u", "https://attacker.example/cert.pem");

        Map<String, Object> canonical = EcP256PublicJwk.canonicalize(JSONObjectUtils.toJSONString(sent));

        assertThat(canonical).containsOnlyKeys("kty", "crv", "x", "y")
                .containsEntry("kty", "EC")
                .containsEntry("crv", "P-256")
                .containsEntry("x", key.getX().toString())
                .containsEntry("y", key.getY().toString());
    }

    @Test
    void canonicalize_reencodesACoordinateWithALeadingZeroAtItsFixedLength() throws Exception {
        ECKey key = new ECKeyGenerator(Curve.P_256).generate();
        byte[] x = key.getX().decode();
        byte[] padded = new byte[x.length + 1];
        System.arraycopy(x, 0, padded, 1, x.length);
        Map<String, Object> sent = new HashMap<>(key.toPublicJWK().toJSONObject());
        sent.put("x", Base64URL.encode(padded).toString());

        Map<String, Object> canonical = EcP256PublicJwk.canonicalize(JSONObjectUtils.toJSONString(sent));

        assertThat(canonical).containsEntry("x", key.getX().toString());
        assertThat(Base64.getUrlDecoder().decode((String) canonical.get("x"))).hasSize(32);
        assertThat(DidKeyDerivation.deriveDidKeyFromJwk(canonical)).startsWith("did:key:z");
    }

    @Test
    void canonicalize_refusesPrivateKeyMaterial() throws Exception {
        String json = new ECKeyGenerator(Curve.P_256).generate().toJSONString();

        assertThatThrownBy(() -> EcP256PublicJwk.canonicalize(json))
                .isInstanceOf(EcP256PublicJwk.RejectedJwkException.class)
                .hasMessage("jwk must not contain private key material");
    }

    @Test
    void canonicalize_refusesAnotherCurveOrKeyType() throws Exception {
        String p384 = new ECKeyGenerator(Curve.P_384).generate().toPublicJWK().toJSONString();
        String rsa = new RSAKeyGenerator(2048).generate().toPublicJWK().toJSONString();
        // RFC 8037 §A.2 public key (its generator needs Tink, absent from the test classpath).
        String okp = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";

        for (String json : new String[]{p384, rsa, okp}) {
            assertThatThrownBy(() -> EcP256PublicJwk.canonicalize(json))
                    .isInstanceOf(EcP256PublicJwk.RejectedJwkException.class)
                    .hasMessageContaining("only EC 'P-256' is accepted");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"{not json", "{\"kty\":\"EC\"}", "[]", "{}"})
    void canonicalize_refusesWhatIsNotAWellFormedJwk(String json) {
        assertThatThrownBy(() -> EcP256PublicJwk.canonicalize(json))
                .isInstanceOf(EcP256PublicJwk.RejectedJwkException.class)
                .hasMessage("jwk is not a well-formed JWK");
    }

    @Test
    void canonicalize_refusesAnOversizedInputBeforeParsingIt() {
        String json = "{\"kty\":\"EC\",\"pad\":\"" + "a".repeat(9000) + "\"}";

        assertThatThrownBy(() -> EcP256PublicJwk.canonicalize(json))
                .isInstanceOf(EcP256PublicJwk.RejectedJwkException.class)
                .hasMessage("jwk exceeds the maximum allowed size");
    }
}
