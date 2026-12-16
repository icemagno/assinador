package br.mil.assinador.users;

import br.mil.assinador.audit.AuditService;
import br.mil.assinador.auth.CertificateInspector.CertInfo;
import br.mil.assinador.db.Sql;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Usuários e histórico de certificados (tabelas users e user_certificates).
 *
 * <p>Regra: um certificado nunca é sobrescrito. Login com certificado desconhecido de um CPF já
 * cadastrado vira uma linha nova em user_certificates, e os antigos continuam lá.
 *
 * <p>ATENÇÃO: enquanto a validação de cadeia ICP-Brasil/AC-Defesa não existir, um certificado
 * autoassinado com o CPF de outra pessoa entra como ela — e fica gravado no histórico dela.
 * A hierarquia é gravada como NAO_VERIFICADA até lá.
 */
@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    public record LoginResult(UserRecord user, UUID certificateId, boolean newlyRegistered, boolean newCertificate) {}

    private final JdbcClient db;
    private final AuditService audit;

    public UserService(JdbcClient db, AuditService audit) {
        this.db = db;
        this.audit = audit;
    }

    @Transactional
    public LoginResult loginWithCertificate(CertInfo cert, String remoteAddr) {
        String cpf = cert.cpf();
        if (cpf == null || !cpf.matches("[0-9]{11}")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                    "Certificado sem CPF reconhecível. (Mapeamento de identidade da AC-Defesa ainda pendente.)");
        }
        X509Certificate x509 = cert.certificate();
        byte[] fp = sha256(encoded(x509));

        // 1) Certificado já conhecido → login normal.
        Optional<Map<String, Object>> known = db.sql("""
                SELECT c.id AS cert_id, u.id AS user_id, u.cpf
                  FROM user_certificates c JOIN users u ON u.id = c.user_id
                 WHERE c.fingerprint_sha256 = ?""")
                .param(fp).query().listOfRows().stream().findFirst();
        if (known.isPresent()) {
            UUID certId = (UUID) known.get().get("cert_id");
            UUID userId = (UUID) known.get().get("user_id");
            if (!cpf.equals(known.get().get("cpf"))) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Certificado vinculado a outro CPF.");
            }
            db.sql("UPDATE user_certificates SET ultimo_uso_em = now() WHERE id = ?").param(certId).update();
            UserRecord user = findById(userId).orElseThrow();
            audit.record("LOGIN", userId, null, certId, remoteAddr, Map.of());
            log.info("LOGIN — origem={} | usuário='{}' | cpf={} | cert={}",
                    remoteAddr, user.fullName(), user.maskedCpf(), Sql.shortFp(fp));
            return new LoginResult(user, certId, false, false);
        }

        // 2) Certificado novo: usuário existente (mesmo CPF) ou autocadastro.
        int inserted = db.sql("INSERT INTO users (cpf, nome) VALUES (?, ?) ON CONFLICT (cpf) DO NOTHING")
                .params(cpf, cert.fullName()).update();
        boolean newlyRegistered = inserted == 1;
        UserRecord user = db.sql("SELECT id, nome, cpf FROM users WHERE cpf = ?")
                .param(cpf)
                .query((rs, n) -> new UserRecord(Sql.uuid(rs, "id"), rs.getString("nome"), rs.getString("cpf")))
                .single();

        UUID certId = db.sql("""
                INSERT INTO user_certificates (user_id, fingerprint_sha256, chave_publica_sha256, hierarquia,
                    titular_dn, emissor_dn, numero_serie, valido_de, valido_ate, certificado_der)
                VALUES (?, ?, ?, 'NAO_VERIFICADA', ?, ?, ?, ?, ?, ?)
                RETURNING id""")
                .params(user.id(), fp, sha256(x509.getPublicKey().getEncoded()),
                        x509.getSubjectX500Principal().getName(), x509.getIssuerX500Principal().getName(),
                        x509.getSerialNumber().toString(16).toUpperCase(),
                        Sql.ts(x509.getNotBefore().toInstant()), Sql.ts(x509.getNotAfter().toInstant()),
                        encoded(x509))
                .query(UUID.class).single();

        audit.record(newlyRegistered ? "AUTOCADASTRO" : "NOVO_CERTIFICADO", user.id(), null, certId, remoteAddr,
                Map.of("emissor", x509.getIssuerX500Principal().getName(),
                        "serie", x509.getSerialNumber().toString(16).toUpperCase()));
        log.info("{} — origem={} | usuário='{}' | cpf={} | cert={}",
                newlyRegistered ? "AUTOCADASTRO" : "NOVO CERTIFICADO (histórico mantido)",
                remoteAddr, user.fullName(), user.maskedCpf(), Sql.shortFp(fp));
        return new LoginResult(user, certId, newlyRegistered, true);
    }

    public Optional<UserRecord> findById(UUID id) {
        return db.sql("SELECT id, nome, cpf FROM users WHERE id = ?")
                .param(id)
                .query((rs, n) -> new UserRecord(Sql.uuid(rs, "id"), rs.getString("nome"), rs.getString("cpf")))
                .optional();
    }

    public Optional<UserRecord> findById(String id) {
        try {
            return findById(UUID.fromString(id));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    public List<UserRecord> listAllSorted() {
        return db.sql("SELECT id, nome, cpf FROM users ORDER BY upper(nome)")
                .query((rs, n) -> new UserRecord(Sql.uuid(rs, "id"), rs.getString("nome"), rs.getString("cpf")))
                .list();
    }

    /** Nome de todos os usuários (poucas dezenas): evita uma consulta por linha na árvore. */
    public Map<UUID, String> namesById() {
        Map<UUID, String> names = new LinkedHashMap<>();
        for (UserRecord u : listAllSorted()) {
            names.put(u.id(), u.fullName());
        }
        return names;
    }

    /** Id do certificado com esse fingerprint, se ele pertencer ao usuário. */
    public Optional<UUID> findCertificateOfUser(UUID userId, String fingerprintHex) {
        byte[] fp;
        try {
            fp = Sql.hexToBytes(fingerprintHex);
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        return db.sql("SELECT id FROM user_certificates WHERE user_id = ? AND fingerprint_sha256 = ?")
                .params(userId, fp).query(UUID.class).optional();
    }

    /** Certificado X.509 guardado (DER). */
    public java.security.cert.X509Certificate certificate(UUID certificateId) {
        byte[] der = db.sql("SELECT certificado_der FROM user_certificates WHERE id = ?")
                .param(certificateId).query(byte[].class).single();
        try {
            return (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(new java.io.ByteArrayInputStream(der));
        } catch (Exception e) {
            throw new IllegalStateException("Certificado guardado inválido: " + certificateId, e);
        }
    }

    /** Certificado mais recente do usuário (usado pelos dados fictícios). */
    public Optional<UUID> latestCertificateOf(UUID userId) {
        return db.sql("SELECT id FROM user_certificates WHERE user_id = ? ORDER BY primeiro_uso_em DESC LIMIT 1")
                .param(userId).query(UUID.class).optional();
    }

    private static byte[] encoded(X509Certificate c) {
        try {
            return c.getEncoded();
        } catch (Exception e) {
            throw new IllegalArgumentException("Certificado inválido", e);
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
