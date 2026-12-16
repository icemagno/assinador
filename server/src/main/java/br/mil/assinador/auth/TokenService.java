package br.mil.assinador.auth;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Emite e valida tokens de sessão assinados com HMAC-SHA256 para comunicação Agente <-> Servidor.
 *
 * <p>Formato: base64url("userId|exp|jti") + "." + HMAC. O {@code jti} identifica o token e permite
 * revogá-lo no logout (tabela revoked_tokens, até o vencimento do token).
 *
 * <p>Chave HMAC: lida de {@code assinador.token.key-file} (criada na primeira subida se não existir),
 * para que os tokens sobrevivam a reinícios. Em produção, apontar para o Docker secret. Vazio = chave
 * aleatória em memória (testes).
 */
@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);
    private static final long TOKEN_TTL_SECONDS = 8 * 3600; // 8 horas

    private final SecureRandom random = new SecureRandom();
    private final byte[] secretKey;
    private final JdbcClient db;

    public TokenService(JdbcClient db, @Value("${assinador.token.key-file:}") String keyFile) {
        this.db = db;
        this.secretKey = loadOrCreateKey(keyFile);
    }

    private byte[] loadOrCreateKey(String keyFile) {
        byte[] key = new byte[32];
        if (keyFile == null || keyFile.isBlank()) {
            random.nextBytes(key);
            log.warn("Chave de token em memória: tokens não sobrevivem a reinício do servidor.");
            return key;
        }
        Path p = Path.of(keyFile).toAbsolutePath().normalize();
        try {
            if (Files.exists(p)) {
                byte[] existing = Files.readAllBytes(p);
                if (existing.length < 32) {
                    throw new IllegalStateException("Chave de token muito curta em " + p + " (mínimo 32 bytes).");
                }
                return existing;
            }
            Files.createDirectories(p.getParent());
            random.nextBytes(key);
            Files.write(p, key);
            log.info("Chave de token criada em {}", p);
            return key;
        } catch (IOException e) {
            throw new UncheckedIOException("Falha ao ler/criar a chave de token em " + p, e);
        }
    }

    public String issueToken(String userId) {
        long exp = Instant.now().getEpochSecond() + TOKEN_TTL_SECONDS;
        byte[] jtiRaw = new byte[16];
        random.nextBytes(jtiRaw);
        String jti = Base64.getUrlEncoder().withoutPadding().encodeToString(jtiRaw);
        String payload = userId + "|" + exp + "|" + jti;
        String encodedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        String sig = sign(encodedPayload);
        return encodedPayload + "." + sig;
    }

    public String verifyAndExtractUserId(String authorizationHeader) {
        Claims c = parse(authorizationHeader);
        return c == null ? null : c.userId();
    }

    /**
     * Revoga o token (logout). Devolve o userId do token revogado, ou null se o token já era inválido.
     */
    public String revoke(String authorizationHeader) {
        Claims c = parse(authorizationHeader);
        if (c == null) {
            return null;
        }
        db.sql("DELETE FROM revoked_tokens WHERE expira_em < now()").update();
        db.sql("INSERT INTO revoked_tokens (jti, user_id, expira_em) VALUES (?, ?, ?) ON CONFLICT (jti) DO NOTHING")
                .params(c.jti(), UUID.fromString(c.userId()),
                        OffsetDateTime.ofInstant(Instant.ofEpochSecond(c.exp()), ZoneOffset.UTC))
                .update();
        return c.userId();
    }

    private record Claims(String userId, long exp, String jti) {}

    private Claims parse(String authorizationHeader) {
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
            String[] parts = decoded.split("\\|", -1);
            if (parts.length != 3 || parts[0].isEmpty() || parts[2].isEmpty()) {
                return null;
            }
            UUID.fromString(parts[0]);
            long exp = Long.parseLong(parts[1]);
            if (Instant.now().getEpochSecond() > exp || isRevoked(parts[2])) {
                return null;
            }
            return new Claims(parts[0], exp, parts[2]);
        } catch (Exception e) {
            return null;
        }
    }

    private boolean isRevoked(String jti) {
        return db.sql("SELECT EXISTS (SELECT 1 FROM revoked_tokens WHERE jti = ?)")
                .param(jti).query(Boolean.class).single();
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
