package es.in2.issuer.backend.shared.domain.service;

import es.in2.issuer.backend.shared.domain.model.enums.DeliveryMode;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.EnumSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DeliveryEligibilityResolverTest {

    private static final String BOUND = "learcredential.employee.w3c.4";
    private static final String UNBOUND = "gx.labelcredential.w3c.2";
    // A ceiling narrower than every mode, mocked to exercise the intersection itself. Since EUD-254
    // AD-9 no real type has one, bound or not (EUD-406 AC-12).
    private static final String NARROW_CEILING_TYPE = "narrow.ceiling.type";

    private static final Set<DeliveryMode> WALLET_ONLY = EnumSet.of(DeliveryMode.EMAIL, DeliveryMode.UI);
    private static final Set<DeliveryMode> ALL_MODES = EnumSet.allOf(DeliveryMode.class);

    @Mock
    private TenantCredentialProfileService tenantCredentialProfileService;

    @Mock
    private SchemaDeliveryCeiling schemaDeliveryCeiling;

    @InjectMocks
    private DeliveryEligibilityResolver resolver;

    @Nested
    class DefaultsToTheCeiling {

        @Test
        void resolveEligibleModes_noConfigAndUnboundType_defaultsToEveryMode() {
            when(schemaDeliveryCeiling.resolveEligibleModes(UNBOUND)).thenReturn(ALL_MODES);
            // findConfiguredDeliveryModes always emits (AD-8): an empty Set is the "not configured"
            // sentinel, never an empty Mono.
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(UNBOUND)).thenReturn(Mono.just(Set.of()));

            StepVerifier.create(resolver.resolveEligibleModes(UNBOUND))
                    .assertNext(modes -> assertEquals(ALL_MODES, modes))
                    .verifyComplete();
        }

        /** EUD-254 AD-9 (EUD-406 AC-12): a bound type has the same ceiling, every mode. */
        @Test
        void resolveEligibleModes_noConfigAndBoundType_defaultsToEveryMode() {
            when(schemaDeliveryCeiling.resolveEligibleModes(BOUND)).thenReturn(ALL_MODES);
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(BOUND)).thenReturn(Mono.just(Set.of()));

            StepVerifier.create(resolver.resolveEligibleModes(BOUND))
                    .assertNext(modes -> assertEquals(ALL_MODES, modes))
                    .verifyComplete();
        }
    }

    @Nested
    class ConfigurationNarrowsButNeverWidens {

        @Test
        void resolveEligibleModes_configNarrowerThanCeiling_returnsTheConfiguredSubset() {
            when(schemaDeliveryCeiling.resolveEligibleModes(UNBOUND)).thenReturn(ALL_MODES);
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(UNBOUND))
                    .thenReturn(Mono.just(EnumSet.of(DeliveryMode.EMAIL)));

            StepVerifier.create(resolver.resolveEligibleModes(UNBOUND))
                    .assertNext(modes -> assertEquals(Set.of(DeliveryMode.EMAIL), modes))
                    .verifyComplete();
        }

        /** EUD-254 AD-9 (EUD-406 AC-12): {@code direct} configured for a bound type is honoured. */
        @Test
        void resolveEligibleModes_configEnablingDirectOnBoundType_isHonoured() {
            when(schemaDeliveryCeiling.resolveEligibleModes(BOUND)).thenReturn(ALL_MODES);
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(BOUND))
                    .thenReturn(Mono.just(EnumSet.of(DeliveryMode.DIRECT, DeliveryMode.EMAIL)));

            StepVerifier.create(resolver.resolveEligibleModes(BOUND))
                    .assertNext(modes -> assertEquals(Set.of(DeliveryMode.DIRECT, DeliveryMode.EMAIL), modes))
                    .verifyComplete();
        }

        @Test
        void resolveEligibleModes_configPartlyAboveTheCeiling_intersectsTheRestAway() {
            when(schemaDeliveryCeiling.resolveEligibleModes(NARROW_CEILING_TYPE)).thenReturn(WALLET_ONLY);
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(NARROW_CEILING_TYPE))
                    .thenReturn(Mono.just(EnumSet.of(DeliveryMode.DIRECT, DeliveryMode.EMAIL)));

            StepVerifier.create(resolver.resolveEligibleModes(NARROW_CEILING_TYPE))
                    .assertNext(modes -> assertEquals(Set.of(DeliveryMode.EMAIL), modes))
                    .verifyComplete();
        }

        @Test
        void resolveEligibleModes_configEntirelyAboveTheCeiling_returnsEmptyRatherThanTheCeiling() {
            when(schemaDeliveryCeiling.resolveEligibleModes(NARROW_CEILING_TYPE)).thenReturn(WALLET_ONLY);
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(NARROW_CEILING_TYPE))
                    .thenReturn(Mono.just(EnumSet.of(DeliveryMode.DIRECT)));

            // Empty is the honest answer: the tenant configured exactly one mode and the ceiling excludes it.
            // Falling back to the ceiling here would silently ignore the tenant's own policy.
            StepVerifier.create(resolver.resolveEligibleModes(NARROW_CEILING_TYPE))
                    .assertNext(modes -> assertEquals(Set.of(), modes))
                    .verifyComplete();
        }
    }

    @Nested
    class CeilingErrorsPropagateAsOnError {

        /**
         * Code review (EUD-168): the ceiling lookup must stay deferred inside the reactive chain, not run
         * eagerly when this method is called. Constructing the Mono here must not throw even though the
         * mocked ceiling always throws -- only subscribing (StepVerifier.create) may trigger it.
         */
        @Test
        void resolveEligibleModes_unknownConfigId_signalsOnErrorRatherThanThrowingAtAssembly() {
            when(schemaDeliveryCeiling.resolveEligibleModes("unknown"))
                    .thenThrow(new IllegalStateException("Unknown credential_configuration_id reached the delivery ceiling: unknown"));

            Mono<Set<DeliveryMode>> result = resolver.resolveEligibleModes("unknown");

            StepVerifier.create(result)
                    .expectError(IllegalStateException.class)
                    .verify();
        }

        /**
         * Security review (F6): findConfiguredDeliveryModes now errors for a type that is not
         * enabled at all, instead of emitting an empty Set that this resolver would otherwise
         * default to the ceiling. Confirms the resolver applies no onErrorReturn/onErrorResume
         * of its own -- the error must reach the issuance caller untouched (ES-09).
         */
        @Test
        void resolveEligibleModes_typeNotEnabled_signalsOnErrorRatherThanDefaultingToCeiling() {
            when(schemaDeliveryCeiling.resolveEligibleModes(UNBOUND)).thenReturn(ALL_MODES);
            when(tenantCredentialProfileService.findConfiguredDeliveryModes(UNBOUND))
                    .thenReturn(Mono.error(new es.in2.issuer.backend.shared.domain.exception.CredentialConfigurationNotEnabledException(
                            "Credential configuration id '" + UNBOUND + "' is not enabled for this tenant")));

            StepVerifier.create(resolver.resolveEligibleModes(UNBOUND))
                    .expectError(es.in2.issuer.backend.shared.domain.exception.CredentialConfigurationNotEnabledException.class)
                    .verify();
        }
    }
}
