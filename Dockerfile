# ---------------------------------------------------------------------------
# Multi-stage build for the Issuer Core Backend
# ---------------------------------------------------------------------------

# --- Stage 1: build --------------------------------------------------------
FROM docker.io/gradle:9.9.3-jdk25 AS build
ARG SKIP_TESTS=false
# Audit starter (DT-002 AD-12), build stage only, never in the final image. ENABLE_AUDIT empty: build.gradle
# decides (full mode with credentials, public without). ENABLE_AUDIT=true requires GITHUB_ACTOR and GITHUB_TOKEN
# (read:packages) and fails without them; false forces the public mode, with the no-op audit trail.
ARG ENABLE_AUDIT=
ARG GITHUB_ACTOR=
ARG GITHUB_TOKEN=
WORKDIR /workspace
COPY build.gradle settings.gradle ./
COPY gradle ./gradle
COPY config ./config
COPY src ./src
RUN AUDIT_MODE=""; \
    if [ -n "$ENABLE_AUDIT" ]; then AUDIT_MODE="-PenableAudit=$ENABLE_AUDIT"; fi; \
    if [ "$SKIP_TESTS" = "true" ]; then \
      gradle build --no-daemon $AUDIT_MODE -x test -x auditTest \
        -x checkstyleMain -x checkstyleTest -x checkstyleAudit -x checkstyleAuditTest; \
    else \
      gradle build --no-daemon $AUDIT_MODE; \
    fi

# --- Stage 2: runtime ------------------------------------------------------
FROM eclipse-temurin:25-jre-alpine
RUN addgroup -S nonroot && adduser -S nonroot -G nonroot

# ADOT Java Agent — activated via JAVA_TOOL_OPTIONS="-javaagent:/opt/aws-opentelemetry-agent.jar"
ARG ADOT_VERSION=2.11.2
ARG ADOT_SHA256=dfec7527f36526709e682922e51760b56f0a45775237d9d42c845b712eeeca23
ADD --chmod=444 \
    https://github.com/aws-observability/aws-otel-java-instrumentation/releases/download/v${ADOT_VERSION}/aws-opentelemetry-agent.jar \
    /opt/aws-opentelemetry-agent.jar
RUN echo "${ADOT_SHA256}  /opt/aws-opentelemetry-agent.jar" | sha256sum -c -

USER nonroot
WORKDIR /app
COPY --from=build /workspace/build/libs/*.jar /app/issuer.jar
ENTRYPOINT ["java", "-jar", "/app/issuer.jar"]
