package br.mil.assinador.auth;

import br.mil.assinador.auth.AuthDtos.ChallengeResponse;
import br.mil.assinador.auth.AuthDtos.LoginRequest;
import br.mil.assinador.auth.AuthDtos.LoginResponse;
import br.mil.assinador.auth.CertificateInspector.CertInfo;
import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import br.mil.assinador.documents.DocumentDtos.UserDto;
import br.mil.assinador.documents.DocumentService;
import br.mil.assinador.dev.DemoData;
import org.springframework.beans.factory.ObjectProvider;
import br.mil.assinador.users.UserService;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final Duration CHALLENGE_TTL = Duration.ofSeconds(60);

    private final SecureRandom random = new SecureRandom();
    private final Map<String, Instant> activeChallenges = new ConcurrentHashMap<>();

    private final CertificateInspector inspector;
    private final UserService userService;
    private final DocumentService documentService;
    private final TokenService tokenService;
    private final ObjectProvider<DemoData> demoData;

    public AuthService(CertificateInspector inspector, UserService userService,
                       DocumentService documentService, TokenService tokenService,
                       ObjectProvider<DemoData> demoData) {
        this.inspector = inspector;
        this.userService = userService;
        this.documentService = documentService;
        this.tokenService = tokenService;
        this.demoData = demoData;
    }

    public ChallengeResponse issueChallenge(String remoteAddr) {
        purgeExpiredChallenges();
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        String nonce = Base64.getEncoder().encodeToString(raw);
        Instant expiresAt = Instant.now().plus(CHALLENGE_TTL);
        activeChallenges.put(nonce, expiresAt);
        log.info("Desafio criptográfico emitido para agente em {} (expira em 60 s).", remoteAddr);
        return new ChallengeResponse(nonce, expiresAt);
    }

    public LoginResponse login(LoginRequest req, String remoteAddr) {
        if (req == null || req.nonce() == null || req.nonce().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Nonce do desafio ausente.");
        }
        Instant expiresAt = activeChallenges.remove(req.nonce());
        if (expiresAt == null || Instant.now().isAfter(expiresAt)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Desafio criptográfico inválido ou expirado.");
        }

        byte[] nonceBytes;
        byte[] sigBytes;
        try {
            nonceBytes = Base64.getDecoder().decode(req.nonce());
            sigBytes = Base64.getDecoder().decode(req.signatureBase64());
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Assinatura ou nonce em Base64 inválido.");
        }

        X509Certificate cert;
        try {
            cert = inspector.parseCertificatePem(req.certificatePem());
            cert.checkValidity();
            inspector.verifyPublicKeyMatchesCertificate(cert, req.publicKeyPem());
            inspector.verifyChallengeSignature(cert, nonceBytes, sigBytes);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, e.getMessage());
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Certificado fora do período de validade ou inválido: " + e.getMessage());
        }

        CertInfo info = inspector.inspect(cert);
        UserService.LoginResult login = userService.loginWithCertificate(info, remoteAddr);
        String userId = login.user().id().toString();

        // Dados fictícios de desenvolvimento (desligados em produção).
        demoData.ifAvailable(d -> d.ensureDemoDocuments(login.user()));
        String token = tokenService.issueToken(userId);
        TreeResponseDto tree = documentService.getTree(userId);

        return new LoginResponse(
                token,
                login.newlyRegistered(),
                new UserDto(userId, login.user().fullName(), true),
                tree
        );
    }

    private void purgeExpiredChallenges() {
        Instant now = Instant.now();
        activeChallenges.entrySet().removeIf(e -> now.isAfter(e.getValue()));
    }
}
