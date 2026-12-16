package br.mil.assinador.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/** Trilha de auditoria (tabela audit_events). Roda na transação de quem chama. */
@Service
public class AuditService {

    private final JdbcClient db;
    private final ObjectMapper json;

    public AuditService(JdbcClient db, ObjectMapper json) {
        this.db = db;
        this.json = json;
    }

    public void record(String evento, UUID userId, UUID documentId, UUID certificateId, String ip, Map<String, ?> detalhes) {
        String det;
        try {
            det = json.writeValueAsString(detalhes == null ? Map.of() : detalhes);
        } catch (JsonProcessingException e) {
            det = "{}";
        }
        db.sql("""
                INSERT INTO audit_events (evento, user_id, document_id, certificate_id, ip, detalhes)
                VALUES (?, ?, ?, ?, CAST(? AS inet), CAST(? AS jsonb))""")
                .params(evento, userId, documentId, certificateId, ip, det)
                .update();
    }

    public boolean exists(String evento) {
        return db.sql("SELECT EXISTS (SELECT 1 FROM audit_events WHERE evento = ?)")
                .param(evento).query(Boolean.class).single();
    }
}
