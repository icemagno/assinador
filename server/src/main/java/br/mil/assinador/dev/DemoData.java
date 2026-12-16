package br.mil.assinador.dev;

import br.mil.assinador.audit.AuditService;
import br.mil.assinador.auth.CertificateInspector;
import br.mil.assinador.documents.DemoDocuments;
import br.mil.assinador.users.UserRecord;
import br.mil.assinador.users.UserService;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Map;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Dados fictícios de desenvolvimento ({@code assinador.dev.dados-ficticios=true}). Desligar em produção.
 *
 * <ul>
 *   <li>Na subida: 5 usuários fictícios, cada um com um certificado autoassinado gerado na hora.</li>
 *   <li>No primeiro login de um usuário real: 6 documentos de exemplo em estados variados, ligados a ele.
 *       Acontece uma única vez por banco (marcado em audit_events como DADOS_FICTICIOS).</li>
 * </ul>
 * Para recomeçar do zero: parar o servidor e apagar a pasta {@code server/data}.
 */
@Component
@ConditionalOnProperty(prefix = "assinador.dev", name = "dados-ficticios", havingValue = "true")
public class DemoData implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoData.class);
    private static final String MARCA = "DADOS_FICTICIOS";

    private static final String[][] USUARIOS = {
            {"ANA PAULA SOUZA", "11122233344"},
            {"BRUNO HENRIQUE REIS", "22233344455"},
            {"CARLOS EDUARDO LIMA", "33344455566"},
            {"DANIELA FERREIRA MELO", "44455566677"},
            {"EDUARDO NOGUEIRA SANTOS", "55566677788"},
    };

    private final UserService users;
    private final DemoDocuments documents;
    private final CertificateInspector inspector;
    private final AuditService audit;
    private final JdbcClient db;

    public DemoData(UserService users, DemoDocuments documents, CertificateInspector inspector,
                    AuditService audit, JdbcClient db) {
        this.users = users;
        this.documents = documents;
        this.inspector = inspector;
        this.audit = audit;
        this.db = db;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        int criados = 0;
        for (String[] u : USUARIOS) {
            boolean existe = db.sql("SELECT EXISTS (SELECT 1 FROM users WHERE cpf = ?)")
                    .param(u[1]).query(Boolean.class).single();
            if (!existe) {
                users.loginWithCertificate(inspector.inspect(fakeCertificate(u[0], u[1])), null);
                criados++;
            }
        }
        if (criados > 0) {
            log.info("Dados fictícios: {} usuários de exemplo criados.", criados);
        }
    }

    /** Cria os documentos de exemplo no primeiro login de um usuário real (uma vez por banco). */
    @Transactional
    public void ensureDemoDocuments(UserRecord loggedUser) {
        db.sql("SELECT pg_advisory_xact_lock(4242)").query().listOfRows();
        if (audit.exists(MARCA)) {
            return;
        }
        Map<String, UserRecord> byCpf = new java.util.HashMap<>();
        for (UserRecord u : users.listAllSorted()) {
            byCpf.put(u.cpf(), u);
        }
        documents.create(loggedUser, byCpf);
        audit.record(MARCA, loggedUser.id(), null, null, null, Map.of("documentos", 6));
        log.info("Dados fictícios: 6 documentos de exemplo criados e ligados a '{}'.", loggedUser.fullName());
    }

    private static X509Certificate fakeCertificate(String nome, String cpf) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair kp = kpg.generateKeyPair();
        X500Name subject = new X500Name("CN=" + nome + ":" + cpf + ", OU=Dados Ficticios, O=Assinador");
        X500Name issuer = new X500Name("CN=AC Ficticia de Desenvolvimento, O=Assinador");
        Instant now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(now.toEpochMilli()).add(new BigInteger(cpf)),
                Date.from(now.minus(1, ChronoUnit.DAYS)), Date.from(now.plus(3650, ChronoUnit.DAYS)), subject, kp.getPublic());
        return new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate())));
    }
}
