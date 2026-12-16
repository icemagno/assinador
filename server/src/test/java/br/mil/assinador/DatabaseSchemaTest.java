package br.mil.assinador;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.MessageDigest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

/** Confere que o Flyway aplicou o V1 num PostgreSQL real (embutido) e que as regras do banco valem. */
@SpringBootTest
@ActiveProfiles("test")
class DatabaseSchemaTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void migracaoAplicadaComTodasAsTabelas() {
        List<String> tabelas = jdbc.queryForList(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY 1",
                String.class);
        assertThat(tabelas).contains("users", "user_certificates", "documents", "document_versions",
                "signature_steps", "signing_leases", "revoked_tokens", "audit_events", "flyway_schema_history");
        assertThat(jdbc.queryForObject("SELECT version()", String.class)).startsWith("PostgreSQL 16");
    }

    @Test
    void certificadoNaoPodeSerApagadoNemAlterado() throws Exception {
        UUID user = novoUsuario("12345678901");
        UUID cert = novoCertificado(user, "cert-a");

        assertThatThrownBy(() -> jdbc.update("DELETE FROM user_certificates WHERE id = ?", cert))
                .isInstanceOf(DataAccessException.class).hasMessageContaining("não podem ser excluídos");
        assertThatThrownBy(() -> jdbc.update("UPDATE user_certificates SET numero_serie = 'X' WHERE id = ?", cert))
                .isInstanceOf(DataAccessException.class).hasMessageContaining("imutáveis");
        // Só os campos de uso podem mudar.
        assertThat(jdbc.update("UPDATE user_certificates SET ultimo_uso_em = now() WHERE id = ?", cert)).isEqualTo(1);
    }

    @Test
    void apenasUmaEtapaAtualPorDocumento() throws Exception {
        UUID a = novoUsuario("11111111111");
        UUID b = novoUsuario("22222222222");
        UUID doc = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO documents (id, remetente_id, titulo, nome_arquivo, detentor_id, capacidade_slots,
                    sha256_original, caminho_relativo)
                VALUES (?, ?, 'Oficio', 'oficio.pdf', ?, 20, ?, ?)""", doc, a, b, sha256("x"), "documents/teste/" + doc + ".pdf");
        jdbc.update("INSERT INTO signature_steps (document_id, ordem, user_id, status) VALUES (?, 1, ?, 'ATUAL')", doc, b);

        assertThatThrownBy(() -> jdbc.update(
                "INSERT INTO signature_steps (document_id, ordem, user_id, status) VALUES (?, 2, ?, 'ATUAL')", doc, a))
                .isInstanceOf(DataAccessException.class).hasMessageContaining("uq_step_uma_atual");
    }

    private UUID novoUsuario(String cpf) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO users (id, cpf, nome) VALUES (?, ?, 'TESTE')", id, cpf);
        return id;
    }

    private UUID novoCertificado(UUID user, String semente) throws Exception {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO user_certificates (id, user_id, fingerprint_sha256, chave_publica_sha256, hierarquia,
                    titular_dn, emissor_dn, numero_serie, valido_de, valido_ate, certificado_der)
                VALUES (?, ?, ?, ?, 'ICP_BRASIL', 'CN=TESTE', 'CN=AC TESTE', ?, now(), now() + interval '1 year', ?)""",
                id, user, sha256(semente), sha256(semente + "-pk"), semente.toUpperCase(), new byte[]{1, 2, 3});
        return id;
    }

    private static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes());
    }
}
