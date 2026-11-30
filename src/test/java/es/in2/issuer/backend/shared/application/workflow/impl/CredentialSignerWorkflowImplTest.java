package es.in2.issuer.backend.shared.application.workflow.impl;

import es.in2.issuer.backend.shared.domain.service.FixedSigningConfigService;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEntry;
import es.in2.issuer.backend.shared.domain.model.audit.AuditEventType;
import es.in2.issuer.backend.shared.domain.model.audit.AuditResult;
import es.in2.issuer.backend.shared.domain.model.dto.credential.profile.CredentialProfile;
import es.in2.issuer.backend.shared.domain.spi.RecordingAuditTrail;
import es.in2.issuer.backend.shared.domain.util.factory.GenericCredentialBuilder;
import es.in2.issuer.backend.shared.domain.util.sdjwt.SdJwtPayloadBuilder;
import es.in2.issuer.backend.shared.infrastructure.config.CredentialProfileRegistry;
import es.in2.issuer.backend.signing.domain.model.SigningType;
import es.in2.issuer.backend.signing.domain.model.dto.SigningRequest;
import es.in2.issuer.backend.signing.domain.model.dto.SigningResult;
import es.in2.issuer.backend.signing.domain.spi.SigningProvider;
import es.in2.issuer.backend.signing.infrastructure.adapter.DelegatingSigningProvider;
import es.in2.issuer.backend.signing.infrastructure.audit.SignatureAttemptRecorder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import com.upokecenter.cbor.CBORObject;
import es.in2.issuer.backend.shared.domain.util.Base45Codec;

import java.io.ByteArrayInputStream;
import java.net.ConnectException;
import java.util.zip.InflaterInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.mockito.Mockito.*;
import static es.in2.issuer.backend.shared.domain.util.Constants.CWT_VC;
import static es.in2.issuer.backend.shared.domain.util.Constants.JWT_VC_JSON;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;

@ExtendWith(MockitoExtension.class)
class CredentialSignerWorkflowImplTest {

    @Spy
    private ObjectMapper objectMapper = new ObjectMapper();

    @Mock
    private DelegatingSigningProvider delegatingSigningProvider;

    @Mock
    private GenericCredentialBuilder genericCredentialBuilder;

    @Mock
    private CredentialProfileRegistry credentialProfileRegistry;

    @Mock
    private SdJwtPayloadBuilder sdJwtPayloadBuilder;

    private final RecordingAuditTrail auditTrail = new RecordingAuditTrail();

    @Spy
    private SignatureAttemptRecorder signatureAttemptRecorder = new SignatureAttemptRecorder(auditTrail, FixedSigningConfigService.qtsp());

    @InjectMocks
    private CredentialSignerWorkflowImpl credentialSignerWorkflow;

    @Test
    void signCredential_jwtVcJsonSignedWithACertificate_stagesSignatureRequestedWithTheFingerprintOfTheSigningCertificate() throws Exception {
        // Arrange
        byte[] certificate = "certificate-der".getBytes(StandardCharsets.UTF_8);
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"alg\":\"ES256\",\"x5c\":[\"" + Base64.getEncoder().encodeToString(certificate) + "\"]}")
                        .getBytes(StandardCharsets.UTF_8));
        String signedCredential = header + ".payload.signature";
        CredentialProfile profile = buildProfile("learcredential.employee.w3c.4");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.employee.w3c.4")).thenReturn(profile);
        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq("enrichedData"), any())).thenReturn(Mono.just("{}"));
        when(delegatingSigningProvider.sign(any()))
                .thenReturn(Mono.just(new SigningResult(SigningType.JADES, signedCredential)));
        String expectedHash = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate));

        // Act
        Mono<String> signed = credentialSignerWorkflow.signCredential(
                token, "enrichedData", "learcredential.employee.w3c.4", JWT_VC_JSON, Collections.emptyMap(), issuanceId, email);

        // Assert
        StepVerifier.create(signed).expectNext(signedCredential).verifyComplete();
        AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditEventType.SIGNATURE_REQUESTED, entry.type());
        assertEquals(AuditResult.SUCCESS, entry.result());
        assertEquals("issuance:" + issuanceId, entry.resource());
        assertEquals("Attestation", entry.details().get("signed_object"));
        assertEquals("ES256", entry.details().get("signature_algorithm"));
        assertEquals(expectedHash, entry.details().get("signing_certificate"));
    }

    @Test
    void signCredential_providerUnreachable_stagesSignatureRequestedFailureAndKeepsTheError() {
        // Arrange
        CredentialProfile profile = buildProfile("learcredential.employee.w3c.4");
        ConnectException original = new ConnectException("refused");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.employee.w3c.4")).thenReturn(profile);
        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq("enrichedData"), any())).thenReturn(Mono.just("{}"));
        when(delegatingSigningProvider.sign(any())).thenReturn(Mono.error(original));

        // Act
        Mono<String> signed = credentialSignerWorkflow.signCredential(
                token, "enrichedData", "learcredential.employee.w3c.4", JWT_VC_JSON, Collections.emptyMap(), issuanceId, email);

        // Assert
        StepVerifier.create(signed).expectErrorMatches(error -> error == original).verify();
        AuditEntry entry = auditTrail.stagedInNewTransaction().getFirst();
        assertEquals(AuditResult.FAILURE, entry.result());
        assertEquals("ProviderUnavailable", entry.reason());
    }

    private final String token = "some-token";
    private final String issuanceId = "d290f1ee-6c54-4b01-90e6-d701748f0851";
    private final String email = "alice@example.com";

    private CredentialProfile buildProfile(String credentialType) {
        return CredentialProfile.builder()
                .credentialConfigurationId(credentialType + "_config")
                .credentialDefinition(CredentialProfile.CredentialDefinition.builder()
                        .type(List.of("VerifiableCredential", credentialType)).build())
                .build();
    }

    @Test
    void signCredential_jwtVcJson_success() {
        String enrichedDataSet = "enrichedData";
        String unsignedPayload = "{\"credentialSubject\":{\"name\":\"Test\"},\"issuer\":{\"id\":\"did:key:issuer1\"}}";
        String signedCredential = "signed-jwt";

        CredentialProfile profile = buildProfile("learcredential.employee.w3c.4");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.employee.w3c.4")).thenReturn(profile);

        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq(enrichedDataSet), any()))
                .thenReturn(Mono.just(unsignedPayload));
        when(delegatingSigningProvider.sign(any()))
                .thenReturn(Mono.just(new SigningResult(SigningType.JADES, signedCredential)));

        StepVerifier.create(
                        credentialSignerWorkflow.signCredential(
                                token, enrichedDataSet, "learcredential.employee.w3c.4",
                                JWT_VC_JSON, Collections.emptyMap(), issuanceId, email)
                )
                .assertNext(result -> assertEquals(signedCredential, result))
                .verifyComplete();

        verify(genericCredentialBuilder).buildJwtPayload(eq(profile), eq(enrichedDataSet), any());
        verify(delegatingSigningProvider).sign(argThat(req -> "vc+jwt".equals(req.typ())));
    }

    /**
     * cwt_vc: the attestation goes to CBOR, is signed as COSE, and the signed COSE is deflated and written in Base45
     * (RFC 9285), the text a QR carries.
     */
    @Test
    @DisplayName("CredentialSignerWorkflowImpl.signCredential - cwt_vc - signs the CBOR as COSE and answers the deflated COSE in Base45")
    void CredentialSignerWorkflowImpl_signCredential_signsTheCborAsCoseAndAnswersTheDeflatedCoseInBase45() throws Exception {
        String unsignedPayload = "{\"credentialSubject\":{\"name\":\"Test\"},\"issuer\":\"did:key:issuer1\"}";
        byte[] signedCose = "signed-cose-bytes".repeat(20).getBytes(StandardCharsets.UTF_8);
        CredentialProfile profile = buildProfile("learcredential.employee.w3c.4");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.employee.w3c.4")).thenReturn(profile);
        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq("enrichedData"), any()))
                .thenReturn(Mono.just(unsignedPayload));
        when(delegatingSigningProvider.sign(any()))
                .thenReturn(Mono.just(new SigningResult(SigningType.COSE, Base64.getEncoder().encodeToString(signedCose))));

        String signed = credentialSignerWorkflow.signCredential(
                token, "enrichedData", "learcredential.employee.w3c.4", CWT_VC, Collections.emptyMap(), issuanceId, email)
                .block();

        assertThat(inflate(Base45Codec.decode(signed))).isEqualTo(signedCose);
        ArgumentCaptor<SigningRequest> request = ArgumentCaptor.forClass(SigningRequest.class);
        verify(delegatingSigningProvider).sign(request.capture());
        assertThat(request.getValue().type()).isEqualTo(SigningType.COSE);
        assertThat(Base64.getDecoder().decode(request.getValue().data()))
                .isEqualTo(CBORObject.FromJSONString(unsignedPayload).EncodeToBytes());
    }

    private static byte[] inflate(byte[] deflated) throws Exception {
        try (InflaterInputStream in = new InflaterInputStream(new ByteArrayInputStream(deflated))) {
            return in.readAllBytes();
        }
    }

    @Test
    void signCredential_unsupportedCredentialType_throwsError() {
        when(credentialProfileRegistry.getByConfigurationId("UNKNOWN_TYPE")).thenReturn(null);

        StepVerifier.create(
                        credentialSignerWorkflow.signCredential(
                                token, "dataSet", "UNKNOWN_TYPE",
                                JWT_VC_JSON, Collections.emptyMap(), issuanceId, email)
                )
                .expectErrorMatches(throwable ->
                        throwable instanceof IllegalArgumentException &&
                                throwable.getMessage().contains("Unsupported credential type: UNKNOWN_TYPE")
                )
                .verify();
    }

    @Test
    void signCredential_unsupportedFormat_throwsError() {
        String enrichedDataSet = "enrichedData";

        CredentialProfile profile = buildProfile("learcredential.employee.w3c.4");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.employee.w3c.4")).thenReturn(profile);

        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq(enrichedDataSet), any()))
                .thenReturn(Mono.just("{\"credentialSubject\":{}}"));

        StepVerifier.create(
                        credentialSignerWorkflow.signCredential(
                                token, enrichedDataSet, "learcredential.employee.w3c.4",
                                "unsupported_format", Collections.emptyMap(), issuanceId, email)
                )
                .expectErrorMatches(throwable ->
                        throwable instanceof IllegalArgumentException &&
                                throwable.getMessage().contains("Unsupported credential format")
                )
                .verify();
    }

    @Test
    void signCredential_withNullCnf_defaultsToEmptyMap() {
        String enrichedDataSet = "enrichedData";
        String unsignedPayload = "{\"credentialSubject\":{\"name\":\"Test\"},\"issuer\":{\"id\":\"did:key:issuer1\"}}";
        String signedCredential = "signed-jwt";

        CredentialProfile profile = buildProfile("learcredential.machine.w3c.3");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.machine.w3c.3")).thenReturn(profile);

        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq(enrichedDataSet), any()))
                .thenReturn(Mono.just(unsignedPayload));
        when(delegatingSigningProvider.sign(any()))
                .thenReturn(Mono.just(new SigningResult(SigningType.JADES, signedCredential)));

        StepVerifier.create(
                        credentialSignerWorkflow.signCredential(
                                token, enrichedDataSet, "learcredential.machine.w3c.3",
                                JWT_VC_JSON, null, issuanceId, email)
                )
                .assertNext(result -> assertEquals(signedCredential, result))
                .verifyComplete();
    }

    @Test
    void signCredential_doesNotAddSubClaim() {
        String enrichedDataSet = "enrichedData";
        // VCDM v2.0: credentialSubject at root, no vc wrapper
        String unsignedPayload = "{\"credentialSubject\":{\"id\":\"did:example:123\",\"name\":\"Test\"},\"issuer\":{\"id\":\"did:key:issuer1\"}}";
        String signedCredential = "signed-jwt";

        CredentialProfile profile = buildProfile("learcredential.employee.w3c.4");
        when(credentialProfileRegistry.getByConfigurationId("learcredential.employee.w3c.4")).thenReturn(profile);

        when(genericCredentialBuilder.buildJwtPayload(eq(profile), eq(enrichedDataSet), any()))
                .thenReturn(Mono.just(unsignedPayload));
        when(delegatingSigningProvider.sign(any()))
                .thenReturn(Mono.just(new SigningResult(SigningType.JADES, signedCredential)));

        StepVerifier.create(
                        credentialSignerWorkflow.signCredential(
                                token, enrichedDataSet, "learcredential.employee.w3c.4",
                                JWT_VC_JSON, Map.of(), issuanceId, email)
                )
                .assertNext(result -> assertEquals(signedCredential, result))
                .verifyComplete();

        ArgumentCaptor<SigningRequest> requestCaptor =
                ArgumentCaptor.forClass(SigningRequest.class);

        verify(delegatingSigningProvider).sign(requestCaptor.capture());
        String payload = requestCaptor.getValue().data();
        assertThat(payload).doesNotContain("\"sub\"");

        verify(delegatingSigningProvider).sign(argThat(req -> "vc+jwt".equals(req.typ())));
    }
}
