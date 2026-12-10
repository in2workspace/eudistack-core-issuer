package es.in2.issuer.backend.shared.infrastructure.service;

import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEventType;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NoOpAuditTrailAdapterTest {

    private final NoOpAuditTrailAdapter adapter = new NoOpAuditTrailAdapter(false);
    private final AuditEntry entry = AuditEntry.success(AuditEventType.ISSUANCE_REQUESTED, "issuance:1", Map.of());

    @Test
    void stage_anyEntry_completesWithoutEffect() {
        // Arrange & Act
        Mono<Void> staged = adapter.stage(entry);

        // Assert
        StepVerifier.create(staged).verifyComplete();
    }

    @Test
    void stageInNewTransaction_anyEntry_completesWithoutEffect() {
        // Arrange & Act
        Mono<Void> staged = adapter.stageInNewTransaction(entry);

        // Assert
        StepVerifier.create(staged).verifyComplete();
    }

    @Test
    void withCorrelationId_aFlow_returnsTheSameFlowUntouched() {
        // Arrange
        Mono<String> flow = Mono.just("result");

        // Act
        Mono<String> scoped = adapter.withCorrelationId("process-1", flow);

        // Assert
        StepVerifier.create(scoped).expectNext("result").verifyComplete();
    }

    @Test
    void asSystem_aFlow_returnsTheSameFlowUntouched() {
        // Arrange
        Mono<String> flow = Mono.just("result");

        // Act
        Mono<String> scoped = adapter.asSystem("sandbox", "issuer", flow);

        // Assert
        StepVerifier.create(scoped).expectNext("result").verifyComplete();
    }

    @Test
    void asHolder_aFlow_returnsTheSameFlowUntouched() {
        // Arrange
        Mono<String> flow = Mono.just("result");

        // Act
        Mono<String> scoped = adapter.asHolder("issuance-1", flow);

        // Assert
        StepVerifier.create(scoped).expectNext("result").verifyComplete();
    }

    @Test
    void auditNotRequired_theNoOpStarts() {
        new ApplicationContextRunner().withUserConfiguration(NoOpAuditTrailAdapter.class)
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(NoOpAuditTrailAdapter.class));
    }

    @Test
    void auditRequired_theNoOpStopsTheStartUp() {
        // DT-002 AD-12: AUDIT_REQUIRED=true on an image without audit, or with the publisher off
        new ApplicationContextRunner().withUserConfiguration(NoOpAuditTrailAdapter.class)
                .withPropertyValues("auditoria.required=true")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("auditoria.required is true")
                        .hasMessageContaining("no-op"));
    }

    @Test
    void auditRequired_constructedDirectly_throws() {
        assertThatThrownBy(() -> new NoOpAuditTrailAdapter(true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("AUDIT_REQUIRED");
    }

    @Test
    void publisherEnabled_theNoOpIsNotCreated() {
        new ApplicationContextRunner().withUserConfiguration(NoOpAuditTrailAdapter.class)
                .withPropertyValues("auditoria.publisher.enabled=true", "auditoria.required=true")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(NoOpAuditTrailAdapter.class));
    }
}
