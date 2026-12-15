package es.in2.issuer.backend.shared.domain.model.dto.credential.profile;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CredentialProfileBindingInvariantTest {

    private static final Map<String, CredentialProfile.ProofTypeConfig> JWT_PROOF =
            Map.of("jwt", CredentialProfile.ProofTypeConfig.builder()
                    .proofSigningAlgValuesSupported(Set.of("ES256"))
                    .build());

    private static CredentialProfile.CredentialProfileBuilder profile(String configId) {
        return CredentialProfile.builder()
                .credentialConfigurationId(configId)
                .format("jwt_vc_json");
    }

    @Nested
    class Invariant1_TheTwoOid4vciFieldsTravelTogether {

        @Test
        void validate_bothPresent_passes() {
            assertThatCode(() -> CredentialProfileBindingInvariant.validate(
                    profile("learcredential.employee.w3c.4")
                            .cryptographicBindingMethodsSupported(Set.of("did:key"))
                            .proofTypesSupported(JWT_PROOF)
                            .build()))
                    .doesNotThrowAnyException();
        }

        @Test
        void validate_bothAbsent_passes() {
            assertThatCode(() -> CredentialProfileBindingInvariant.validate(
                    profile("gx.labelcredential.w3c.2").build()))
                    .doesNotThrowAnyException();
        }

        @Test
        void validate_bindingMethodsWithoutProofTypes_failsNamingProfileAndField() {
            CredentialProfile profile = profile("some.profile.1")
                    .cryptographicBindingMethodsSupported(Set.of("did:key"))
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("some.profile.1")
                    .hasMessageContaining("cryptographic_binding_methods_supported");
        }

        @Test
        void validate_proofTypesWithoutBindingMethods_failsNamingProfileAndField() {
            CredentialProfile profile = profile("some.profile.2")
                    .proofTypesSupported(JWT_PROOF)
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("some.profile.2")
                    .hasMessageContaining("proof_types_supported");
        }

        @Test
        void validate_bindingMethodsWithEmptyProofTypes_failsNamingProfileAndField() {
            CredentialProfile profile = profile("some.profile.4")
                    .cryptographicBindingMethodsSupported(Set.of("did:key"))
                    .proofTypesSupported(Map.of())
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("removing the key");
        }

        /**
         * EC-01. An empty object is not an absent field. Invariant 1 alone cannot catch the case where
         * both fields are emptied together -- it reads them as "agreeing" (both absent) -- so this check
         * must run unconditionally, independent of invariant 1's comparison.
         */
        @Test
        void validate_proofTypesSupportedPresentButEmpty_failsNamingProfileAndField() {
            CredentialProfile profile = profile("some.profile.5")
                    .proofTypesSupported(Map.of())
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("some.profile.5")
                    .hasMessageContaining("proof_types_supported")
                    .hasMessageContaining("removing the key");
        }

        @Test
        void validate_cryptographicBindingMethodsSupportedPresentButEmpty_failsNamingProfileAndField() {
            CredentialProfile profile = profile("some.profile.6")
                    .cryptographicBindingMethodsSupported(Set.of())
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("some.profile.6")
                    .hasMessageContaining("cryptographic_binding_methods_supported")
                    .hasMessageContaining("removing the key");
        }

        @Test
        void validate_bothFieldsPresentButEmptyTogether_stillFailsRatherThanReadingAsAbsence() {
            CredentialProfile profile = profile("some.profile.7")
                    .cryptographicBindingMethodsSupported(Set.of())
                    .proofTypesSupported(Map.of())
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("some.profile.7");
        }
    }

    @Nested
    class Invariant2_CnfRequiredNeedsAProofSource {

        @Test
        void validate_cnfRequiredWithProofTypes_passes() {
            assertThatCode(() -> CredentialProfileBindingInvariant.validate(
                    profile("learcredential.employee.w3c.4")
                            .cryptographicBindingMethodsSupported(Set.of("did:key"))
                            .proofTypesSupported(JWT_PROOF)
                            .cnfRequired(true)
                            .build()))
                    .doesNotThrowAnyException();
        }

        @Test
        void validate_cnfRequiredWithoutProofTypesOnAnOrdinaryType_failsAtStartup() {
            CredentialProfile profile = profile("gx.labelcredential.w3c.2")
                    .cnfRequired(true)
                    .build();

            assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("gx.labelcredential.w3c.2")
                    .hasMessageContaining("cnf_required");
        }
    }

    /**
     * EUD-406 ES-03 (EUD-254 AD-8). There are no exempt types any more: a machine profile with
     * {@code cnf_required} and no {@code proof_types_supported} stops the issuer like any other, naming
     * the type and the field, and the two machine profiles load once they declare their binding.
     */
    @Nested
    class NoExemptTypes {

        @Test
        void validate_machineTypesWithCnfRequiredWithoutProofTypes_fail() {
            for (String configId : new String[]{"learcredential.machine.sd.1", "learcredential.machine.w3c.3"}) {
                CredentialProfile profile = profile(configId).cnfRequired(true).build();

                assertThatThrownBy(() -> CredentialProfileBindingInvariant.validate(profile))
                        .as("machine type %s without proof types must fail", configId)
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining(configId)
                        .hasMessageContaining("cnf_required");
            }
        }

        @Test
        void validate_machineTypesDeclaringTheirBinding_pass() {
            for (String configId : new String[]{"learcredential.machine.sd.1", "learcredential.machine.w3c.3"}) {
                assertThatCode(() -> CredentialProfileBindingInvariant.validate(
                        profile(configId)
                                .cryptographicBindingMethodsSupported(Set.of("did:key"))
                                .proofTypesSupported(JWT_PROOF)
                                .cnfRequired(true)
                                .build()))
                        .as("bound machine type %s must load", configId)
                        .doesNotThrowAnyException();
            }
        }
    }
}
