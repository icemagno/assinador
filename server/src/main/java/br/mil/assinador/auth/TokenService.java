package br.mil.assinador.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Service;

/**
 * Emite e valida tokens de sessão assinados com HMAC-SHA256 para comunicação Agente <-> Servidor.
 */
@Service
public class TokenService {

    private static final long TOKEN_TTL_SECONDS = 8 * 3600; // 8 horas
    private final byte[] secretKey;

    public TokenService() {
        this.secretKey = new byte[32];
        new SecureRandom().nextBytes(this.secretKey);
    }

    public String issueToken(String userId) {
        long exp = Instant.now().getEpochSecond() + TOKEN_TTL_SECONDS;
        String payload = userId + "|" + exp;
        String encodedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        String sig = sign(encodedPayload);
        return encodedPayload + "." + sig;
    }

    public String verifyAndExtractUserId(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            return null;
        }
        String token = authorizationHeader.substring("Bearer ".length()).trim();
        int dot = token.indexOf('.');
        if (dot <= 0 || dot >= token.length() - 1) {
            return null;
        }
        String encodedPayload = token.substring(0, dot);
        String providedSig = token.substring(dot + 1);
        String expectedSig = sign(encodedPayload);
        if (!MessageDigest.isEqual(
                providedSig.getBytes(StandardCharsets.UTF_8),
                expectedSig.getBytes(StandardCharsets.UTF_8))) {
            return null;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(encodedPayload), StandardCharsets.UTF_8);
            int sep = decoded.lastIndexOf('|');
            if (sep <= 0) {
                return null;
            }
            String userId = decoded.substring(0, sep);
            long exp = Long.parseLong(decoded.substring(sep + 1));
            if (Instant.now().getEpochSecond() > exp) {
                return null;
            }
            return userId;
        } catch (Exception e) {
            return null;
        }
    }

    private String sign(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secretKey, "HmacSHA256"));
            byte[] raw = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } catch (Exception e) {
            throw new IllegalStateException("Erro ao assinar token", e);
        }
    }
}
