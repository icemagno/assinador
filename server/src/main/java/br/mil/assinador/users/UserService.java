package br.mil.assinador.users;

import br.mil.assinador.auth.CertificateInspector.CertInfo;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Serviço de usuários (sem PostgreSQL nesta etapa, conforme autorizado).
 * Verifica existência por CPF, realiza autocadastro no primeiro login e registra
 * em log o recebimento validado dos dados do agente local.
 */
@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    public record LookupResult(UserRecord user, boolean newlyRegistered) {}

    private final Map<String, UserRecord> usersById = new ConcurrentHashMap<>();
    private final Map<String, String> userIdByCpf = new ConcurrentHashMap<>();
    private final Map<String, String> userIdByFingerprint = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger(10);

    public UserService() {
        // Usuários de exemplo iniciais (enquanto o banco de dados não está conectado).
        seedExample("usr-ana", "ANA PAULA SOUZA", "11122233344", "4A:11:9C:00:E2:01");
        seedExample("usr-bruno", "BRUNO HENRIQUE REIS", "22233344455", "7C:22:0F:00:11:9A");
        seedExample("usr-carlos", "CARLOS EDUARDO LIMA", "33344455566", "91:08:FA:00:44:7B");
        seedExample("usr-daniela", "DANIELA FERREIRA MELO", "44455566677", "5E:90:B1:00:3D:88");
        seedExample("usr-eduardo", "EDUARDO NOGUEIRA SANTOS", "55566677788", "8B:44:12:00:9C:10");
    }

    private void seedExample(String id, String fullName, String cpf, String fp) {
        String masked = "***." + cpf.substring(3, 6) + "." + cpf.substring(6, 9) + "-**";
        UserRecord rec = new UserRecord(id, fullName, cpf, masked, "AC Exemplo", fp);
        usersById.put(id, rec);
        userIdByCpf.put(cpf, id);
        userIdByFingerprint.put(fp, id);
    }

    public synchronized LookupResult findOrRegisterFromAgent(CertInfo cert, String remoteAddr) {
        String existingId = null;
        if (cert.cpf() != null && !cert.cpf().isBlank()) {
            existingId = userIdByCpf.get(cert.cpf());
        }
        if (existingId == null) {
            existingId = userIdByFingerprint.get(cert.fingerprintSha256());
        }

        if (existingId != null) {
            UserRecord existing = usersById.get(existingId);
            // Atualiza fingerprint em caso de renovação de certificado com o mesmo CPF.
            UserRecord updated = new UserRecord(
                    existing.id(),
                    cert.fullName(),
                    existing.cpf().isBlank() ? cert.cpf() : existing.cpf(),
                    existing.maskedCpf().isBlank() ? cert.maskedCpf() : existing.maskedCpf(),
                    cert.issuerCn(),
                    cert.fingerprintSha256()
            );
            usersById.put(updated.id(), updated);
            userIdByFingerprint.put(cert.fingerprintSha256(), updated.id());

            log.info(
                    "AGENTE LOCAL AUTENTICADO [USUÁRIO JÁ CADASTRADO] — origem={} | id={} | nome='{}' | cpf={} | emissor='{}' | fp={}",
                    remoteAddr, updated.id(), updated.fullName(),
                    updated.maskedCpf().isBlank() ? "(não informado)" : updated.maskedCpf(),
                    updated.issuerCn(), shortFp(updated.certFingerprint())
            );
            return new LookupResult(updated, false);
        }

        String newId = "usr-" + seq.incrementAndGet();
        UserRecord created = new UserRecord(
                newId,
                cert.fullName(),
                cert.cpf(),
                cert.maskedCpf(),
                cert.issuerCn(),
                cert.fingerprintSha256()
        );
        usersById.put(newId, created);
        if (cert.cpf() != null && !cert.cpf().isBlank()) {
            userIdByCpf.put(cert.cpf(), newId);
        }
        userIdByFingerprint.put(cert.fingerprintSha256(), newId);

        log.info(
                "AGENTE LOCAL AUTENTICADO [AUTOCADASTRO REALIZADO] — origem={} | id={} | nome='{}' | cpf={} | emissor='{}' | fp={} (dados de certificado e chave pública recebidos e validados corretamente; persistência em banco ainda pendente)",
                remoteAddr, created.id(), created.fullName(),
                created.maskedCpf().isBlank() ? "(não informado)" : created.maskedCpf(),
                created.issuerCn(), shortFp(created.certFingerprint())
        );
        return new LookupResult(created, true);
    }

    public Optional<UserRecord> findById(String id) {
        return Optional.ofNullable(usersById.get(id));
    }

    public List<UserRecord> listAllSorted() {
        return usersById.values().stream()
                .sorted(Comparator.comparing(u -> u.fullName().toUpperCase()))
                .toList();
    }

    private static String shortFp(String fp) {
        if (fp == null || fp.length() <= 17) {
            return fp;
        }
        return fp.substring(0, 11) + "…" + fp.substring(fp.length() - 5);
    }
}
