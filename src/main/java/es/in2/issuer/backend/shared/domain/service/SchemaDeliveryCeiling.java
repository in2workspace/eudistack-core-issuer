package es.in2.issuer.backend.shared.domain.service;

import es.in2.issuer.backend.shared.domain.exception.DeliveryModeNotEligibleException;
import es.in2.issuer.backend.shared.domain.model.dto.credential.profile.CredentialProfile;
import es.in2.issuer.backend.shared.domain.model.enums.DeliveryMode;
import es.in2.issuer.backend.shared.domain.spi.CredentialProfileCatalog;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.EnumSet;
import java.util.Set;

/**
 * The set of delivery modes a credential type's <em>schema</em> allows -- the ceiling that no tenant
 * configuration may exceed (ADR-110, EUD-168 AD-1).
 *
 * <p>Every known type allows the three modes, bound to a holder or not (EUD-254 design 1.1, AD-9).
 * Holder binding no longer narrows the ceiling: with {@code direct} the holder key travels in the
 * request, and step 12 of the issuance checks it ({@code IssuanceWorkflowImpl}); with {@code email}
 * or {@code ui} the key comes from the wallet's proof of possession (AD-8).
 *
 * <p>The distinction that matters is <em>ceiling</em> versus <em>default</em>. Tenant configuration
 * narrows what the schema permits; it never widens it. An unconfigured entry defaults to the ceiling.
 *
 * <p>Deliberately free of I/O: it reads the profile registry and nothing else, so it can be called
 * from the issuance path without adding a round trip, and tested without mocks beyond the registry.
 */
@Service
@RequiredArgsConstructor
public class SchemaDeliveryCeiling {

    private final CredentialProfileCatalog credentialProfileCatalog;

    /**
     * The modes this credential type's schema permits.
     *
     * <p>Every mode, whether the type is bound to a holder or not (AD-9).
     *
     * @throws IllegalStateException if the type is unknown -- callers on the issuance path validate
     *         the {@code credential_configuration_id} earlier, so reaching here with an unknown one is
     *         a programming error, not a user error.
     */
    public Set<DeliveryMode> resolveEligibleModes(String credentialConfigurationId) {
        CredentialProfile profile = credentialProfileCatalog.getByConfigurationId(credentialConfigurationId);
        if (profile == null) {
            throw new IllegalStateException(
                    "Unknown credential_configuration_id reached the delivery ceiling: "
                            + credentialConfigurationId);
        }
        return EnumSet.allOf(DeliveryMode.class);
    }

    /**
     * @throws DeliveryModeNotEligibleException naming both the rejected mode and what remains
     *         available -- a message that says only what is forbidden leaves the caller guessing.
     */
    public void validateWithinCeiling(String credentialConfigurationId, Set<DeliveryMode> requestedModes) {
        Set<DeliveryMode> ceiling = resolveEligibleModes(credentialConfigurationId);
        for (DeliveryMode mode : requestedModes) {
            if (!ceiling.contains(mode)) {
                throw new DeliveryModeNotEligibleException(String.format(
                        "Delivery mode '%s' is not eligible for credential type '%s'. Eligible modes: %s",
                        mode.value, credentialConfigurationId, DeliveryMode.toCanonicalCsv(ceiling)));
            }
        }
    }

}
