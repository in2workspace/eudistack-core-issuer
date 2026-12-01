package es.in2.issuer.backend.shared.infrastructure.service;

import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.spi.AuditTrailPort;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * The audit trail while {@code auditoria.publisher.enabled} is off: it records nothing and runs every flow
 * untouched, so wiring the use cases to the port changes no behaviour.
 *
 * <p>It never stays silent (DT-002 AD-12): it logs a WARN when it is created, and with {@code auditoria.required}
 * ({@code AUDIT_REQUIRED}) the service does not start, so an environment that must audit cannot run without it.
 */
@Slf4j
@Component
@ConditionalOnBooleanProperty(name = "auditoria.publisher.enabled", havingValue = false, matchIfMissing = true)
public class NoOpAuditTrailAdapter implements AuditTrailPort {

    public NoOpAuditTrailAdapter(@Value("${auditoria.required:false}") boolean required) {
        if (required) {
            throw new IllegalStateException("auditoria.required is true (AUDIT_REQUIRED) but the audit trail is the "
                    + "no-op: set auditoria.publisher.enabled (AUDIT_PUBLISHER_ENABLED) on an image built with the "
                    + "audit starter (-PenableAudit=true)");
        }
        log.warn("Audit trail disabled: no audit event is recorded (auditoria.publisher.enabled is false, or this "
                + "build has no audit starter)");
    }

    @Override
    public Mono<Void> stage(AuditEntry entry) {
        return Mono.empty();
    }

    @Override
    public Mono<Void> stageInNewTransaction(AuditEntry entry) {
        return Mono.empty();
    }

    @Override
    public <T> Mono<T> withCorrelationId(String correlationId, Mono<T> flow) {
        return flow;
    }

    @Override
    public <T> Mono<T> asSystem(String tenant, String actorId, Mono<T> flow) {
        return flow;
    }

    @Override
    public <T> Mono<T> asSystem(String actorId, Mono<T> flow) {
        return flow;
    }

    @Override
    public <T> Mono<T> inTenant(String tenant, Mono<T> flow) {
        return flow;
    }

    @Override
    public <T> Mono<T> asHolder(String issuanceId, Mono<T> flow) {
        return flow;
    }
}
