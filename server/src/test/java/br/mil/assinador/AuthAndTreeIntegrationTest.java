package br.mil.assinador;

import static org.assertj.core.api.Assertions.assertThat;

import br.mil.assinador.auth.AuthDtos.ChallengeResponse;
import br.mil.assinador.auth.AuthDtos.LoginRequest;
import br.mil.assinador.auth.AuthDtos.LoginResponse;
import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthAndTreeIntegrationTest {

    @Autowired
    private TestRestTemplate rest;

    @Test
    void challengeLoginAutoRegisterAndTreeFlow() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=98765432100:MARCOS ANTONIO FERREIRA, O=ICP-Brasil");
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(System.currentTimeMillis()),
                Date.from(now.minus(1, ChronoUnit.HOURS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)),
                subject,
                kp.getPublic()
        );
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(builder.build(signer));

        String certPem = toPem("CERTIFICATE", cert.getEncoded());
        String pubPem = toPem("PUBLIC KEY", kp.getPublic().getEncoded());

        // 1º login: deve fazer autocadastro por CPF e devolver a árvore
        ChallengeResponse ch1 = rest.getForObject("/api/auth/challenge", ChallengeResponse.class);
        assertThat(ch1).isNotNull();
        byte[] sig1 = signRsa(kp, Base64.getDecoder().decode(ch1.nonce()));

        ResponseEntity<LoginResponse> resp1 = rest.postForEntity(
                "/api/auth/login",
                new LoginRequest(certPem, List.of(), pubPem, ch1.nonce(), Base64.getEncoder().encodeToString(sig1)),
                LoginResponse.class
        );
        assertThat(resp1.getStatusCode()).isEqualTo(HttpStatus.OK);
        LoginResponse login1 = resp1.getBody();
        assertThat(login1).isNotNull();
        assertThat(login1.newlyRegistered()).isTrue();
        assertThat(login1.user().fullName()).isEqualTo("MARCOS ANTONIO FERREIRA");
        assertThat(login1.accessToken()).isNotBlank();
        assertThat(login1.tree().folders()).isNotEmpty();

        // 2º login com o mesmo CPF: deve reconhecer usuário já cadastrado (newlyRegistered = false)
        ChallengeResponse ch2 = rest.getForObject("/api/auth/challenge", ChallengeResponse.class);
        byte[] sig2 = signRsa(kp, Base64.getDecoder().decode(ch2.nonce()));
        ResponseEntity<LoginResponse> resp2 = rest.postForEntity(
                "/api/auth/login",
                new LoginRequest(certPem, List.of(), pubPem, ch2.nonce(), Base64.getEncoder().encodeToString(sig2)),
                LoginResponse.class
        );
        assertThat(resp2.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resp2.getBody()).isNotNull();
        assertThat(resp2.getBody().newlyRegistered()).isFalse();
        assertThat(resp2.getBody().user().id()).isEqualTo(login1.user().id());

        // Consulta GET /api/tree com Bearer token
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(login1.accessToken());
        ResponseEntity<TreeResponseDto> treeResp = rest.exchange(
                "/api/tree", HttpMethod.GET, new HttpEntity<>(headers), TreeResponseDto.class);
        assertThat(treeResp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(treeResp.getBody()).isNotNull();
        assertThat(treeResp.getBody().folders())
                .anyMatch(f -> f.user().isSelf() && f.user().fullName().equals("MARCOS ANTONIO FERREIRA"));

        // Assinatura adulterada deve retornar 401
        ChallengeResponse ch3 = rest.getForObject("/api/auth/challenge", ChallengeResponse.class);
        byte[] badSig = new byte[256];
        ResponseEntity<String> badResp = rest.postForEntity(
                "/api/auth/login",
                new LoginRequest(certPem, List.of(), pubPem, ch3.nonce(), Base64.getEncoder().encodeToString(badSig)),
                String.class
        );
        assertThat(badResp.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    private static byte[] signRsa(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    private static String toPem(String type, byte[] der) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----\n";
    }
}
