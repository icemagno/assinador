package br.mil.assinador;

import static org.assertj.core.api.Assertions.assertThat;

import br.mil.assinador.auth.AuthDtos.ChallengeResponse;
import br.mil.assinador.auth.AuthDtos.LoginRequest;
import br.mil.assinador.auth.AuthDtos.LoginResponse;
import br.mil.assinador.documents.DocumentDtos.DocumentDetailDto;
import br.mil.assinador.documents.DocumentDtos.FinalizeSignatureRequestDto;
import br.mil.assinador.documents.DocumentDtos.PrepareSignatureRequestDto;
import br.mil.assinador.documents.DocumentDtos.PrepareSignatureResponseDto;
import br.mil.assinador.signing.TestCms;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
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

        // Dados fictícios: 5 usuários de exemplo + o logado, e 6 documentos de exemplo
        assertThat(login1.tree().folders()).hasSize(6);
        assertThat(login1.tree().folders().stream().mapToInt(f -> f.documents().size()).sum()).isEqualTo(6);
        var minhaPasta = login1.tree().folders().stream().filter(f -> f.user().isSelf()).findFirst().orElseThrow();
        var paraAssinar = minhaPasta.documents().stream()
                .filter(d -> d.title().equals("Termo_de_Recebimento_Material.pdf")).findFirst().orElseThrow();
        assertThat(paraAssinar.canSign()).isTrue();

        String meuFp = HexFormat.ofDelimiter(":").withUpperCase()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        String docUrl = "/api/documents/" + paraAssinar.id();

        // Certificado que não é do usuário → 403
        assertThat(rest.exchange(docUrl + "/signatures/prepare", HttpMethod.POST,
                new HttpEntity<>(new PrepareSignatureRequestDto("AA:BB"), headers), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        // CMS fora do perfil (com signing-time) → 400
        PrepareSignatureResponseDto prep0 = prepare(docUrl, meuFp, headers);
        assertThat(finalizeSig(docUrl, prep0, kp, cert, true, headers).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        // Assinatura PAdES real → vai para o próximo (Carlos)
        PrepareSignatureResponseDto prep = prepare(docUrl, meuFp, headers);
        ResponseEntity<String> fin = finalizeSig(docUrl, prep, kp, cert, false, headers);
        assertThat(fin.getStatusCode()).as(fin.getBody()).isEqualTo(HttpStatus.OK);
        ResponseEntity<DocumentDetailDto> det = rest.exchange(docUrl, HttpMethod.GET, new HttpEntity<>(headers), DocumentDetailDto.class);
        assertThat(det.getBody().holderName()).isEqualTo("CARLOS EDUARDO LIMA");
        assertThat(det.getBody().steps().get(1).status()).isEqualTo("ASSINADA");
        assertThat(det.getBody().steps().get(1).slot()).isEqualTo(2);
        assertThat(det.getBody().steps().get(1).certFingerprint()).startsWith(meuFp.substring(0, 11));

        // Reaproveitar o mesmo lease → 409
        assertThat(finalizeSig(docUrl, prep, kp, cert, false, headers).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        // Download: o PDF atual tem a assinatura, válida
        assertSignedPdf(rest.exchange(docUrl + "/content", HttpMethod.GET, new HttpEntity<>(headers), byte[].class).getBody(), cert, 1);

        // Upload: a lista precisa de alguém além do remetente (vazia ou só comigo → 400)
        String me = login1.user().id();
        String ana = rest.exchange("/api/users", HttpMethod.GET, new HttpEntity<>(headers),
                        new org.springframework.core.ParameterizedTypeReference<java.util.Map<String, List<br.mil.assinador.documents.DocumentDtos.UserDto>>>() {})
                .getBody().get("users").stream().filter(u -> u.fullName().contains("ANA")).findFirst().orElseThrow().id();
        HttpHeaders up = new HttpHeaders();
        up.setBearerAuth(login1.accessToken());
        up.setContentType(org.springframework.http.MediaType.MULTIPART_FORM_DATA);
        assertThat(rest.postForEntity("/api/documents", new HttpEntity<>(uploadForm(null), up), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(rest.postForEntity("/api/documents", new HttpEntity<>(uploadForm("[\"" + me + "\"]"), up), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        // Eu em 1º e Ana depois: fica comigo; assino e segue para a Ana
        ResponseEntity<DocumentDetailDto> created = rest.postForEntity("/api/documents",
                new HttpEntity<>(uploadForm("[\"" + me + "\",\"" + ana + "\"]"), up), DocumentDetailDto.class);
        assertThat(created.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(created.getBody().holderId()).isEqualTo(login1.user().id());
        assertThat(created.getBody().canSign()).isTrue();
        String meuDoc = "/api/documents/" + created.getBody().id();
        // Download antes de assinar também funciona
        assertThat(rest.exchange(meuDoc + "/content", HttpMethod.GET, new HttpEntity<>(headers), byte[].class)
                .getStatusCode()).isEqualTo(HttpStatus.OK);
        ResponseEntity<String> fin2 = finalizeSig(meuDoc, prepare(meuDoc, meuFp, headers), kp, cert, false, headers);
        assertThat(fin2.getStatusCode()).as(fin2.getBody()).isEqualTo(HttpStatus.OK);
        DocumentDetailDto enviado = rest.exchange(meuDoc, HttpMethod.GET, new HttpEntity<>(headers), DocumentDetailDto.class).getBody();
        assertThat(enviado.status()).isEqualTo("EM_ASSINATURA");
        assertThat(enviado.holderId()).isEqualTo(ana);
        assertSignedPdf(rest.exchange(meuDoc + "/content", HttpMethod.GET, new HttpEntity<>(headers), byte[].class).getBody(), cert, 1);

        // Logout revoga o token: a mesma chamada passa a retornar 401
        HttpHeaders headers2 = new HttpHeaders();
        headers2.setBearerAuth(resp2.getBody().accessToken());
        assertThat(rest.exchange("/api/tree", HttpMethod.GET, new HttpEntity<>(headers2), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(rest.exchange("/api/auth/logout", HttpMethod.POST, new HttpEntity<>(headers2), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(rest.exchange("/api/tree", HttpMethod.GET, new HttpEntity<>(headers2), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        // O token do outro login continua válido
        assertThat(rest.exchange("/api/tree", HttpMethod.GET, new HttpEntity<>(headers), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.OK);

        // Assinatura sem aceite da declaração de leitura é recusada (400)
        ResponseEntity<String> noDecl = rest.exchange(
                "/api/documents/qualquer/signatures/finalize", HttpMethod.POST,
                new HttpEntity<>(new FinalizeSignatureRequestDto("x", "c2ln", null), headers), String.class);
        assertThat(noDecl.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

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

    private PrepareSignatureResponseDto prepare(String docUrl, String fp, HttpHeaders headers) {
        ResponseEntity<PrepareSignatureResponseDto> r = rest.exchange(docUrl + "/signatures/prepare", HttpMethod.POST,
                new HttpEntity<>(new PrepareSignatureRequestDto(fp), headers), PrepareSignatureResponseDto.class);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        return r.getBody();
    }

    private ResponseEntity<String> finalizeSig(String docUrl, PrepareSignatureResponseDto prep, KeyPair kp,
                                               X509Certificate cert, boolean withSigningTime, HttpHeaders headers) throws Exception {
        byte[] pdf = Base64.getDecoder().decode(prep.preparedPdfBase64());
        int[] br;
        try (PDDocument doc = Loader.loadPDF(pdf)) {
            br = doc.getLastSignatureDictionary().getByteRange();
        }
        byte[] cms = TestCms.sign(TestCms.signedContent(pdf, br), kp.getPrivate(), cert, List.of(cert), withSigningTime);
        return rest.exchange(docUrl + "/signatures/finalize", HttpMethod.POST,
                new HttpEntity<>(new FinalizeSignatureRequestDto(prep.leaseId(), Base64.getEncoder().encodeToString(cms), true), headers),
                String.class);
    }

    private static org.springframework.util.LinkedMultiValueMap<String, Object> uploadForm(String signersJson) {
        org.springframework.util.LinkedMultiValueMap<String, Object> form = new org.springframework.util.LinkedMultiValueMap<>();
        form.add("file", new org.springframework.core.io.ByteArrayResource(
                br.mil.assinador.documents.DemoDocumentsAccess.pdf("Meu oficio")) {
            @Override
            public String getFilename() {
                return "meu_oficio.pdf";
            }
        });
        if (signersJson != null) {
            form.add("signers", signersJson);
        }
        return form;
    }

    private static void assertSignedPdf(byte[] pdf, X509Certificate cert, int expectedSignatures) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdf)) {
            assertThat(doc.getSignatureDictionaries()).hasSize(expectedSignatures);
            PDSignature sig = doc.getLastSignatureDictionary();
            assertThat(sig.getSubFilter()).isEqualTo("ETSI.CAdES.detached");
            int[] br = sig.getByteRange();
            assertThat((long) br[2] + br[3]).isEqualTo(pdf.length);
            CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(sig.getSignedContent(pdf)), sig.getContents(pdf));
            assertThat(cms.getSignerInfos().getSigners().iterator().next()
                    .verify(new JcaSimpleSignerInfoVerifierBuilder().build(cert))).isTrue();
        }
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
