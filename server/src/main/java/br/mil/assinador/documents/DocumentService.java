package br.mil.assinador.documents;

import br.mil.assinador.audit.AuditService;
import br.mil.assinador.auth.CertificateInspector;
import br.mil.assinador.auth.CertificateInspector.CertInfo;
import br.mil.assinador.signing.PdfSigningService;
import br.mil.assinador.signing.SignatureCardRenderer.CardData;
import java.security.cert.X509Certificate;
import br.mil.assinador.db.Sql;
import br.mil.assinador.documents.DocumentDtos.DocumentDetailDto;
import br.mil.assinador.documents.DocumentDtos.DocumentSummaryDto;
import br.mil.assinador.documents.DocumentDtos.SignatureStepDto;
import br.mil.assinador.documents.DocumentDtos.TreeFolderDto;
import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import br.mil.assinador.documents.DocumentDtos.UserDto;
import br.mil.assinador.storage.DocumentStorage;
import br.mil.assinador.users.UserService;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.server.ResponseStatusException;

/**
 * Documentos e fluxo sequencial (PostgreSQL + PDFs em disco).
 *
 * <p>Toda ação sobre um documento roda numa transação com {@code SELECT … FOR UPDATE} na linha do
 * documento, então duas ações simultâneas no mesmo documento são serializadas. Cada ação incrementa
 * {@code revisao_fluxo}.
 *
 * <p>Um arquivo por documento. Cada assinatura (PAdES B-B) é acrescentada ao próprio arquivo:
 * prepare (servidor) → CMS montado e assinado no agente → finalize (servidor confere e grava).
 */
@Service
public class DocumentService {

    private static final Logger log = LoggerFactory.getLogger(DocumentService.class);
    public static final int DEFAULT_SLOT_CAPACITY = 20;

    private final JdbcClient db;
    private final UserService userService;
    private final DocumentStorage storage;
    private final AuditService audit;
    private final PdfSigningService pdfSigning;
    private final CertificateInspector inspector;

    public DocumentService(JdbcClient db, UserService userService, DocumentStorage storage, AuditService audit,
                           PdfSigningService pdfSigning, CertificateInspector inspector) {
        this.db = db;
        this.userService = userService;
        this.storage = storage;
        this.audit = audit;
        this.pdfSigning = pdfSigning;
        this.inspector = inspector;
    }

    public record DownloadedPdf(String filename, byte[] bytes) {}

    // ---------------------------------------------------------------- modelo interno

    static final class Step {
        UUID id;
        boolean isNew;
        int order;
        Integer slot;
        UUID userId;
        String status;
        Instant receivedAt;
        Instant signedAt;
        UUID certificateId;
        byte[] certFingerprint;
        UUID signedVersionId;
        Instant declarationAt;
        UUID reinviteOf;

        static Step fresh(int order, UUID userId, String status, Instant receivedAt) {
            Step s = new Step();
            s.id = UUID.randomUUID();
            s.isNew = true;
            s.order = order;
            s.userId = userId;
            s.status = status;
            s.receivedAt = receivedAt;
            return s;
        }
    }

    static final class Doc {
        UUID id;
        String title;
        String status;
        UUID senderId;
        UUID holderId;
        Instant holderSince;
        Instant createdAt;
        int currentVersion;
        int flowRevision;
        int slotCapacity;
        int slotsUsed;
        byte[] sha256Original;
        String path;
        List<Step> steps = new ArrayList<>();
    }

    // ---------------------------------------------------------------- consultas

    public List<UserDto> listUsers(String currentUserId) {
        return userService.listAllSorted().stream()
                .map(u -> new UserDto(u.id().toString(), u.fullName(), u.id().toString().equals(currentUserId)))
                .toList();
    }

    @Transactional(readOnly = true)
    public TreeResponseDto getTree(String currentUserId) {
        Instant now = Instant.now();
        Map<UUID, String> names = userService.namesById();
        UUID me = UUID.fromString(currentUserId);

        Map<UUID, List<DocumentSummaryDto>> byHolder = new HashMap<>();
        List<Doc> all = loadAll();
        for (Doc d : all) {
            byHolder.computeIfAbsent(d.holderId, k -> new ArrayList<>()).add(toSummary(d, me, now, names));
        }
        for (List<DocumentSummaryDto> list : byHolder.values()) {
            list.sort(Comparator.comparing(DocumentSummaryDto::receivedAt).reversed());
        }

        List<TreeFolderDto> folders = new ArrayList<>(names.size());
        names.forEach((id, name) -> folders.add(new TreeFolderDto(
                new UserDto(id.toString(), name, id.equals(me)), byHolder.getOrDefault(id, List.of()))));

        log.info("Árvore enviada ao agente local (usuário='{}', pastas={}, documentos={}).",
                names.getOrDefault(me, currentUserId), folders.size(), all.size());
        return new TreeResponseDto(currentUserId, now, folders);
    }

    @Transactional(readOnly = true)
    public DocumentDetailDto getDocument(String docId, String currentUserId) {
        Doc d = loadDoc(Sql.parseId(docId, "Documento"), false);
        return toDetail(d, UUID.fromString(currentUserId), Instant.now(), userService.namesById());
    }

    @Transactional(readOnly = true)
    public DownloadedPdf getContent(String docId) {
        Doc d = loadDoc(Sql.parseId(docId, "Documento"), false);
        return new DownloadedPdf(d.title, readCurrentVersion(d));
    }

    // ---------------------------------------------------------------- criação

    @Transactional
    public DocumentDetailDto createDocument(String currentUserId, String title, byte[] pdfBytes, List<String> signerIds) {
        if (pdfBytes == null || pdfBytes.length < 5
                || !(pdfBytes[0] == '%' && pdfBytes[1] == 'P' && pdfBytes[2] == 'D' && pdfBytes[3] == 'F' && pdfBytes[4] == '-')) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Arquivo inválido: apenas documentos PDF válidos (%PDF-) são aceitos.");
        }
        String cleanTitle = (title == null || title.isBlank()) ? "documento.pdf" : title.trim();
        if (!cleanTitle.toLowerCase().endsWith(".pdf")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Apenas arquivos com extensão .pdf são aceitos.");
        }
        UUID sender = UUID.fromString(currentUserId);
        if (signerIds == null) {
            signerIds = List.of();
        }
        if (signerIds.size() > PdfSigningService.SLOTS_POR_PAGINA) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Máximo de " + PdfSigningService.SLOTS_POR_PAGINA + " signatários por documento.");
        }
        Instant now = Instant.now();
        Set<UUID> seen = new HashSet<>();
        List<Step> steps = new ArrayList<>(signerIds.size());
        for (int i = 0; i < signerIds.size(); i++) {
            String sid = signerIds.get(i);
            UUID uid = sid == null ? null : userService.findById(sid).map(u -> u.id()).orElse(null);
            if (uid == null || !seen.add(uid)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Lista de signatários inválida ou com repetição.");
            }
            steps.add(Step.fresh(i + 1, uid, i == 0 ? "ATUAL" : "PENDENTE", i == 0 ? now : null));
        }
        // Sem fluxo não há processo: é preciso ao menos um signatário além do remetente.
        if (seen.stream().noneMatch(u -> !u.equals(sender))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Inclua ao menos um signatário além de você: sem fluxo não há processo de assinatura.");
        }

        int capacity = PdfSigningService.SLOTS_POR_PAGINA;

        Doc d = new Doc();
        d.id = UUID.randomUUID();
        d.title = cleanTitle;
        d.status = "EM_ASSINATURA";
        d.senderId = sender;
        d.holderId = steps.get(0).userId;
        d.holderSince = now;
        d.createdAt = now;
        d.slotCapacity = capacity;
        d.steps = steps;
        insertNew(d, pdfBytes);

        Map<UUID, String> names = userService.namesById();
        audit.record("UPLOAD", sender, d.id, null, null, Map.of("titulo", cleanTitle, "etapas", steps.size()));
        log.info("Documento criado via agente: id={} | titulo='{}' | remetente='{}' | detentor='{}' | etapas={}",
                d.id, cleanTitle, names.get(sender), names.get(d.holderId), steps.size());
        return toDetail(d, sender, now, names);
    }

    /**
     * Grava um documento novo: valida o PDF, acrescenta a página de assinaturas e grava o arquivo
     * único em disco (versão 0 = original, versão 1 = com a página), a linha em documents e as
     * etapas. Também usado pelos dados fictícios, que chegam com etapas já assinadas.
     */
    void insertNew(Doc d, byte[] originalPdf) {
        byte[] withPage = pdfSigning.withSignaturePage(originalPdf);
        d.path = storage.pathFor(d.id, d.createdAt);
        DocumentStorage.PendingWrite w = storage.create(d.path, withPage);
        bindToTransaction(w);
        d.sha256Original = sha256(originalPdf);
        d.currentVersion = 1;
        db.sql("""
                INSERT INTO documents (id, remetente_id, titulo, nome_arquivo, status, detentor_id, detentor_desde,
                    versao_atual, revisao_fluxo, capacidade_slots, slots_utilizados, sha256_original, caminho_relativo,
                    criado_em, encerrado_em)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?)""")
                .params(d.id, d.senderId, d.title, d.title, d.status, d.holderId, Sql.ts(d.holderSince),
                        d.slotCapacity, d.slotsUsed, d.sha256Original, d.path, Sql.ts(d.createdAt),
                        isClosed(d.status) ? Sql.ts(d.holderSince) : null)
                .update();
        insertVersion(d, 0, "ORIGINAL", d.sha256Original, originalPdf.length, d.senderId, d.createdAt);
        insertVersion(d, 1, "COM_PAGINA_ASSINATURAS", w.info().sha256(), w.info().size(), d.senderId, d.createdAt);

        // Dados fictícios: etapas "já assinadas" recebem uma versão SIMULADA cada (sem assinatura real no PDF).
        List<Step> signed = d.steps.stream()
                .filter(s -> "ASSINADA".equals(s.status))
                .sorted(Comparator.comparing(s -> s.slot))
                .toList();
        for (Step s : signed) {
            s.signedVersionId = newSimulatedVersion(d, s.userId, s.signedAt);
        }
        persistSteps(d);
        db.sql("UPDATE documents SET versao_atual = ? WHERE id = ?").params(d.currentVersion, d.id).update();
    }

    // ---------------------------------------------------------------- assinatura (prepare → agente → finalize)

    public record PreparedSignature(String leaseId, int baseVersion, String baseSha256, Instant signingTime, byte[] pdf) {}

    private static final Duration LEASE_TTL = Duration.ofMinutes(2);

    /**
     * Reserva a assinatura (lease de 2 min) e devolve o PDF preparado: o arquivo atual + campo de
     * assinatura com o card no próximo slot + /Contents reservado. O agente confere, assina e chama
     * {@link #finalizeSignature}.
     */
    @Transactional
    public PreparedSignature prepareSignature(String docId, String currentUserId, String certFingerprint) {
        UUID me = UUID.fromString(currentUserId);
        Doc d = loadDoc(Sql.parseId(docId, "Documento"), true);
        Step cur = requireCurrentSigner(d, me);
        if (d.slotsUsed >= d.slotCapacity) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Limite de slots da página de assinaturas atingido.");
        }
        UUID certId = (certFingerprint == null ? java.util.Optional.<UUID>empty()
                : userService.findCertificateOfUser(me, certFingerprint))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN,
                        "O certificado usado não pertence ao usuário autenticado."));
        closeOpenLeases(d.id, me);

        X509Certificate x509 = userService.certificate(certId);
        CertInfo info = inspector.inspect(x509);
        Instant now = Instant.now();
        int slot = d.slotsUsed + 1;
        CardData card = new CardData(info.fullName(), info.maskedCpf(), info.issuerCn(), now);
        PdfSigningService.Prepared prepared = pdfSigning.prepare(readCurrentVersion(d), slot, card, info.fullName());

        UUID leaseId = UUID.randomUUID();
        String tmpPath = storage.savePrepared(leaseId, prepared.pdf());
        onRollback(() -> storage.deletePrepared(tmpPath));
        db.sql("""
                INSERT INTO signing_leases (id, document_id, step_id, user_id, certificate_id, versao_base, revisao_fluxo,
                    slot, caminho_preparado, criado_em, expira_em)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")
                .params(leaseId, d.id, cur.id, me, certId, d.currentVersion, d.flowRevision, slot, tmpPath,
                        Sql.ts(now), Sql.ts(now.plus(LEASE_TTL)))
                .update();

        byte[] baseSha = (byte[]) currentVersionRow(d).get("sha256");
        log.info("Assinatura preparada: doc={} ('{}') | signatario='{}' | slot={} | lease={}",
                d.id, d.title, info.fullName(), slot, leaseId);
        return new PreparedSignature(leaseId.toString(), d.currentVersion, HexFormat.of().formatHex(baseSha), now, prepared.pdf());
    }

    /** Recebe o CMS do agente, confere, grava no PDF e avança o fluxo. */
    @Transactional
    public DocumentDetailDto finalizeSignature(String docId, String currentUserId, String leaseIdStr, byte[] cms) {
        UUID me = UUID.fromString(currentUserId);
        Doc d = loadDoc(Sql.parseId(docId, "Documento"), true);
        UUID leaseId = Sql.parseId(leaseIdStr, "Reserva de assinatura");
        Lease lease = db.sql("SELECT * FROM signing_leases WHERE id = ? AND document_id = ? FOR UPDATE")
                .params(leaseId, d.id)
                .query((rs, n) -> new Lease(Sql.uuid(rs, "user_id"), Sql.uuid(rs, "step_id"), Sql.uuid(rs, "certificate_id"),
                        rs.getInt("versao_base"), rs.getInt("revisao_fluxo"), rs.getInt("slot"), rs.getString("caminho_preparado"),
                        Sql.instant(rs, "criado_em"), Sql.instant(rs, "expira_em"), Sql.instant(rs, "encerrado_em")))
                .optional()
                .orElseThrow(() -> new NoSuchElementException("Reserva de assinatura não encontrada: " + leaseIdStr));
        if (!me.equals(lease.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Esta reserva de assinatura é de outro usuário.");
        }
        if (lease.closedAt() != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Esta reserva de assinatura já foi encerrada.");
        }
        Instant leaseStart = lease.createdAt();
        Instant now = Instant.now();
        if (now.isAfter(lease.expiresAt())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "O prazo de 2 minutos para concluir a assinatura expirou. Assine novamente.");
        }
        if (d.currentVersion != lease.baseVersion() || d.flowRevision != lease.flowRevision()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "O documento mudou desde a preparação. Assine novamente.");
        }
        Step cur = requireCurrentSigner(d, me);
        if (!cur.id.equals(lease.stepId())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A etapa atual mudou desde a preparação. Assine novamente.");
        }

        UUID certId = lease.certificateId();
        X509Certificate x509 = userService.certificate(certId);
        String tmpPath = lease.preparedPath();
        byte[] signed = pdfSigning.complete(storage.readPrepared(tmpPath), cms, x509);

        DocumentStorage.PendingWrite w = storage.append(d.path, (byte[]) currentVersionRow(d).get("sha256"), signed);
        bindToTransaction(w);
        int number = d.currentVersion + 1;
        UUID versionId = insertVersion(d, number, "ASSINADA", w.info().sha256(), w.info().size(), me, now);
        d.currentVersion = number;

        int slot = lease.slot();
        d.slotsUsed = slot;
        cur.status = "ASSINADA";
        cur.slot = slot;
        cur.signedAt = leaseStart;                 // = /M gravado no PDF e hora do card
        cur.certificateId = certId;
        cur.certFingerprint = sha256(encoded(x509));
        cur.declarationAt = now;
        cur.signedVersionId = versionId;

        advanceOrComplete(d, now);
        save(d);
        db.sql("UPDATE signing_leases SET encerrado_em = now(), resultado = 'FINALIZADO' WHERE id = ?").param(leaseId).update();
        onCommit(() -> storage.deletePrepared(tmpPath));

        Map<UUID, String> names = userService.namesById();
        audit.record("ASSINATURA", me, d.id, certId, null,
                Map.of("slot", slot, "versao", number, "declaracaoLeitura", true, "padrao", "PAdES B-B"));
        log.info("Documento ASSINADO (PAdES B-B): doc={} ('{}') | signatario='{}' | slot={} | declaracao_leitura=ACEITA | novo_status={} | detentor='{}'",
                d.id, d.title, names.get(me), slot, d.status, names.get(d.holderId));
        return toDetail(d, me, now, names);
    }

    private record Lease(UUID userId, UUID stepId, UUID certificateId, int baseVersion, int flowRevision, int slot,
                         String preparedPath, Instant createdAt, Instant expiresAt, Instant closedAt) {}

    private Step requireCurrentSigner(Doc d, UUID me) {
        if (!"EM_ASSINATURA".equals(d.status) || !me.equals(d.holderId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Apenas o detentor atual da vez pode assinar este documento.");
        }
        Step cur = findCurrentStep(d);
        if (cur == null || !me.equals(cur.userId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Etapa atual não pertence ao usuário autenticado.");
        }
        return cur;
    }

    /**
     * Encerra leases abertos antes de um novo prepare: expirados → EXPIRADO; do próprio usuário
     * (nova tentativa) → DESCARTADO. Lease válido de outro usuário → 409.
     */
    private void closeOpenLeases(UUID docId, UUID me) {
        List<Map<String, Object>> open = db.sql("""
                SELECT id, user_id, caminho_preparado, (expira_em < now()) AS expirado
                  FROM signing_leases WHERE document_id = ? AND encerrado_em IS NULL""")
                .param(docId).query().listOfRows();
        for (Map<String, Object> l : open) {
            boolean expired = Boolean.TRUE.equals(l.get("expirado"));
            if (!expired && !me.equals(l.get("user_id"))) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Há uma assinatura em andamento neste documento.");
            }
            db.sql("UPDATE signing_leases SET encerrado_em = now(), resultado = ? WHERE id = ?")
                    .params(expired ? "EXPIRADO" : "DESCARTADO", l.get("id")).update();
            String path = (String) l.get("caminho_preparado");
            onCommit(() -> storage.deletePrepared(path));
        }
    }

    private boolean hasActiveLease(UUID docId) {
        return db.sql("SELECT EXISTS (SELECT 1 FROM signing_leases WHERE document_id = ? AND encerrado_em IS NULL AND expira_em > now())")
                .param(docId).query(Boolean.class).single();
    }

    @Transactional
    public DocumentDetailDto cancelDocument(String docId, String currentUserId) {
        Doc d = requireSender(docId, currentUserId);
        if (!"EM_ASSINATURA".equals(d.status) && !"RECOLHIDO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Documento não pode ser cancelado no estado atual.");
        }
        Instant now = Instant.now();
        for (Step s : d.steps) {
            if ("ATUAL".equals(s.status) || "PENDENTE".equals(s.status)) {
                s.status = "CANCELADA";
            }
        }
        d.status = "CANCELADO";
        d.holderId = d.senderId;
        d.holderSince = now;
        return finishAction(d, "CANCELAR", now, "Fluxo cancelado pelo remetente");
    }

    @Transactional
    public DocumentDetailDto recallDocument(String docId, String currentUserId) {
        Doc d = requireSender(docId, currentUserId);
        if (!"EM_ASSINATURA".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Apenas documentos em assinatura podem ser recolhidos.");
        }
        Instant now = Instant.now();
        Step cur = findCurrentStep(d);
        if (cur != null) {
            cur.status = "PENDENTE";
        }
        d.status = "RECOLHIDO";
        d.holderId = d.senderId;
        d.holderSince = now;
        return finishAction(d, "RECOLHER", now, "Documento recolhido pelo remetente");
    }

    @Transactional
    public DocumentDetailDto resendDocument(String docId, String currentUserId) {
        Doc d = requireSender(docId, currentUserId);
        if (!"RECOLHIDO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Apenas documentos recolhidos podem ser reenviados.");
        }
        Instant now = Instant.now();
        advanceOrComplete(d, now);
        return finishAction(d, "REENVIAR", now, "Documento reenviado pelo remetente");
    }

    @Transactional
    public DocumentDetailDto forwardDocument(String docId, String currentUserId) {
        Doc d = requireSender(docId, currentUserId);
        if (!"EM_ASSINATURA".equals(d.status) && !"RECOLHIDO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Não é possível encaminhar no estado atual.");
        }
        Instant now = Instant.now();
        Step target = findCurrentStep(d);
        if (target == null) {
            target = findNextPendingStep(d);
        }
        if (target == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Não há etapa ativa ou pendente para pular.");
        }
        target.status = "PULADA";
        advanceOrComplete(d, now);
        return finishAction(d, "ENCAMINHAR", now, "Etapa pulada pelo remetente");
    }

    @Transactional
    public DocumentDetailDto reinviteSkipped(String docId, String currentUserId, String targetUserId) {
        Doc d = requireSender(docId, currentUserId);
        if ("CANCELADO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Documento cancelado não pode ser reenviado.");
        }
        if (d.slotsUsed >= d.slotCapacity) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Limite de slots atingido.");
        }
        UUID target = userService.findById(targetUserId).map(u -> u.id())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Usuário informado não encontrado."));

        Step skipped = null;
        for (Step s : d.steps) {
            if (s.userId.equals(target)) {
                if ("PULADA".equals(s.status)) {
                    skipped = s;
                } else if ("ATUAL".equals(s.status) || "PENDENTE".equals(s.status) || "ASSINADA".equals(s.status)) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "Este usuário já possui etapa ativa ou assinada.");
                }
            }
        }
        if (skipped == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Signatário não possui etapa pulada neste documento.");
        }

        Instant now = Instant.now();
        int nextOrder = d.steps.stream().mapToInt(s -> s.order).max().orElse(0) + 1;
        Step newStep = Step.fresh(nextOrder, target, "PENDENTE", null);
        newStep.reinviteOf = skipped.id;
        d.steps.add(newStep);
        if ("CONCLUIDO".equals(d.status) || "RECOLHIDO".equals(d.status)) {
            newStep.status = "ATUAL";
            newStep.receivedAt = now;
            d.status = "EM_ASSINATURA";
            d.holderId = target;
            d.holderSince = now;
        }
        return finishAction(d, "REENVIAR_PULADO", now, "Signatário pulado reincluído");
    }

    // ---------------------------------------------------------------- regras auxiliares

    private DocumentDetailDto finishAction(Doc d, String evento, Instant now, String logMsg) {
        save(d);
        Map<UUID, String> names = userService.namesById();
        audit.record(evento, d.senderId, d.id, null, null, Map.of("novoStatus", d.status));
        log.info("{}: doc={} ('{}') | status={} | detentor='{}'",
                logMsg, d.id, d.title, d.status, names.get(d.holderId));
        return toDetail(d, d.senderId, now, names);
    }

    private void advanceOrComplete(Doc d, Instant now) {
        Step next = findNextPendingStep(d);
        if (next != null) {
            next.status = "ATUAL";
            next.receivedAt = now;
            d.status = "EM_ASSINATURA";
            d.holderId = next.userId;
        } else {
            d.status = "CONCLUIDO";
            d.holderId = d.senderId;
        }
        d.holderSince = now;
    }

    private Doc requireSender(String docId, String currentUserId) {
        Doc d = loadDoc(Sql.parseId(docId, "Documento"), true);
        if (!UUID.fromString(currentUserId).equals(d.senderId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Apenas o remetente pode executar esta ação.");
        }
        if (hasActiveLease(d.id)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Há uma assinatura em andamento neste documento. Tente em instantes.");
        }
        return d;
    }

    private static Step findCurrentStep(Doc d) {
        return d.steps.stream().filter(s -> "ATUAL".equals(s.status)).findFirst().orElse(null);
    }

    private static Step findNextPendingStep(Doc d) {
        return d.steps.stream().filter(s -> "PENDENTE".equals(s.status))
                .min(Comparator.comparingInt(s -> s.order)).orElse(null);
    }

    private static boolean isClosed(String status) {
        return "CONCLUIDO".equals(status) || "CANCELADO".equals(status);
    }

    // ---------------------------------------------------------------- arquivo e versões

    private void onCommit(Runnable r) {
        afterCompletion(r, true);
    }

    private void onRollback(Runnable r) {
        afterCompletion(r, false);
    }

    private void afterCompletion(Runnable r, boolean onCommit) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            if (onCommit) {
                r.run();
            }
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCompletion(int status) {
                if ((status == STATUS_COMMITTED) == onCommit) {
                    r.run();
                }
            }
        });
    }

    private static byte[] sha256(byte[] data) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] encoded(X509Certificate c) {
        try {
            return c.getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Faz a gravação em disco acompanhar a transação: confirma no commit, desfaz no rollback. */
    private void bindToTransaction(DocumentStorage.PendingWrite w) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            w.commit();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCompletion(int status) {
                if (status == STATUS_COMMITTED) {
                    w.commit();
                } else {
                    w.rollback();
                }
            }
        });
    }

    private UUID insertVersion(Doc d, int number, String type, byte[] sha256, long size, UUID createdBy, Instant createdAt) {
        UUID id = UUID.randomUUID();
        db.sql("""
                INSERT INTO document_versions (id, document_id, numero, tipo, sha256, tamanho, criado_por, criado_em)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""")
                .params(id, d.id, number, type, sha256, size, createdBy, Sql.ts(createdAt))
                .update();
        return id;
    }

    /** Só para os dados fictícios: versão "assinada" sem assinatura real (repete o SHA-256 anterior). */
    private UUID newSimulatedVersion(Doc d, UUID signer, Instant when) {
        Map<String, Object> cur = currentVersionRow(d);
        int number = d.currentVersion + 1;
        UUID versionId = insertVersion(d, number, "ASSINADA", (byte[]) cur.get("sha256"),
                ((Number) cur.get("tamanho")).longValue(), signer, when);
        d.currentVersion = number;
        return versionId;
    }

    private Map<String, Object> currentVersionRow(Doc d) {
        return db.sql("SELECT sha256, tamanho FROM document_versions WHERE document_id = ? AND numero = ?")
                .params(d.id, d.currentVersion).query().singleRow();
    }

    private byte[] readCurrentVersion(Doc d) {
        return storage.read(d.path, (byte[]) currentVersionRow(d).get("sha256"));
    }

    // ---------------------------------------------------------------- persistência

    private Doc loadDoc(UUID id, boolean forUpdate) {
        List<Doc> found = db.sql("SELECT * FROM documents WHERE id = ?" + (forUpdate ? " FOR UPDATE" : ""))
                .param(id).query(DocumentService::mapDoc).list();
        if (found.isEmpty()) {
            throw new NoSuchElementException("Documento não encontrado: " + id);
        }
        Doc d = found.get(0);
        d.steps = db.sql(STEPS_SQL + " WHERE s.document_id = ? ORDER BY s.ordem")
                .param(id).query(DocumentService::mapStep).list();
        return d;
    }

    private List<Doc> loadAll() {
        Map<UUID, Doc> docs = new LinkedHashMap<>();
        for (Doc d : db.sql("SELECT * FROM documents").query(DocumentService::mapDoc).list()) {
            docs.put(d.id, d);
        }
        db.sql(STEPS_SQL + " ORDER BY s.document_id, s.ordem").query((rs, n) -> {
            Doc d = docs.get(Sql.uuid(rs, "document_id"));
            if (d != null) {
                d.steps.add(mapStep(rs, n));
            }
            return null;
        }).list();
        return new ArrayList<>(docs.values());
    }

    private static final String STEPS_SQL = """
            SELECT s.*, c.fingerprint_sha256
              FROM signature_steps s LEFT JOIN user_certificates c ON c.id = s.certificate_id""";

    private void save(Doc d) {
        persistSteps(d);
        d.flowRevision++;
        db.sql("""
                UPDATE documents
                   SET status = ?, detentor_id = ?, detentor_desde = ?, versao_atual = ?, revisao_fluxo = ?,
                       slots_utilizados = ?,
                       encerrado_em = CASE WHEN ? THEN COALESCE(encerrado_em, now()) ELSE NULL END
                 WHERE id = ?""")
                .params(d.status, d.holderId, Sql.ts(d.holderSince), d.currentVersion, d.flowRevision,
                        d.slotsUsed, isClosed(d.status), d.id)
                .update();
    }

    /**
     * Grava as etapas. As que ficam ATUAL vão por último: o índice único "uma etapa ATUAL por
     * documento" não é adiável, então a antiga precisa deixar de ser ATUAL antes.
     */
    private void persistSteps(Doc d) {
        List<Step> ordered = new ArrayList<>(d.steps);
        ordered.sort(Comparator.comparing(s -> "ATUAL".equals(s.status)));
        for (Step s : ordered) {
            if (s.isNew) {
                db.sql("""
                        INSERT INTO signature_steps (id, document_id, ordem, user_id, status, slot, recebido_em, assinado_em,
                            certificate_id, versao_assinada_id, declaracao_leitura_em, reenvio_de_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")
                        .params(s.id, d.id, s.order, s.userId, s.status, s.slot, Sql.ts(s.receivedAt), Sql.ts(s.signedAt),
                                s.certificateId, s.signedVersionId, Sql.ts(s.declarationAt), s.reinviteOf)
                        .update();
                s.isNew = false;
            } else {
                db.sql("""
                        UPDATE signature_steps
                           SET status = ?, slot = ?, recebido_em = ?, assinado_em = ?, certificate_id = ?,
                               versao_assinada_id = ?, declaracao_leitura_em = ?
                         WHERE id = ?""")
                        .params(s.status, s.slot, Sql.ts(s.receivedAt), Sql.ts(s.signedAt), s.certificateId,
                                s.signedVersionId, Sql.ts(s.declarationAt), s.id)
                        .update();
            }
        }
    }

    private static Doc mapDoc(ResultSet rs, int n) throws SQLException {
        Doc d = new Doc();
        d.id = Sql.uuid(rs, "id");
        d.title = rs.getString("titulo");
        d.status = rs.getString("status");
        d.senderId = Sql.uuid(rs, "remetente_id");
        d.holderId = Sql.uuid(rs, "detentor_id");
        d.holderSince = Sql.instant(rs, "detentor_desde");
        d.createdAt = Sql.instant(rs, "criado_em");
        d.currentVersion = rs.getInt("versao_atual");
        d.flowRevision = rs.getInt("revisao_fluxo");
        d.slotCapacity = rs.getInt("capacidade_slots");
        d.slotsUsed = rs.getInt("slots_utilizados");
        d.sha256Original = rs.getBytes("sha256_original");
        d.path = rs.getString("caminho_relativo");
        return d;
    }

    private static Step mapStep(ResultSet rs, int n) throws SQLException {
        Step s = new Step();
        s.id = Sql.uuid(rs, "id");
        s.order = rs.getInt("ordem");
        int slot = rs.getInt("slot");
        s.slot = rs.wasNull() ? null : slot;
        s.userId = Sql.uuid(rs, "user_id");
        s.status = rs.getString("status");
        s.receivedAt = Sql.instant(rs, "recebido_em");
        s.signedAt = Sql.instant(rs, "assinado_em");
        s.certificateId = Sql.uuid(rs, "certificate_id");
        s.certFingerprint = rs.getBytes("fingerprint_sha256");
        s.signedVersionId = Sql.uuid(rs, "versao_assinada_id");
        s.declarationAt = Sql.instant(rs, "declaracao_leitura_em");
        s.reinviteOf = Sql.uuid(rs, "reenvio_de_id");
        return s;
    }

    // ---------------------------------------------------------------- DTOs

    private DocumentSummaryDto toSummary(Doc d, UUID me, Instant now, Map<UUID, String> names) {
        long days = Math.max(0, Duration.between(d.holderSince, now).toDays());
        String aging = "none";
        if ("EM_ASSINATURA".equals(d.status)) {
            if (days >= 15) aging = "warn15";
            else if (days >= 10) aging = "warn10";
            else if (days >= 5) aging = "warn5";
            else aging = "ok";
        }

        int curStep = 0;
        int signed = 0;
        for (Step s : d.steps) {
            if ("ATUAL".equals(s.status)) curStep = s.order;
            if ("ASSINADA".equals(s.status)) signed++;
        }
        if (curStep == 0) curStep = signed;

        boolean isSender = d.senderId.equals(me);
        boolean canSign = "EM_ASSINATURA".equals(d.status) && d.holderId.equals(me);

        return new DocumentSummaryDto(
                d.id.toString(), d.title, d.status,
                d.senderId.toString(), names.get(d.senderId),
                d.holderId.toString(), names.get(d.holderId),
                d.holderSince, days, aging,
                curStep, d.steps.size(),
                canSign, isSender
        );
    }

    private DocumentDetailDto toDetail(Doc d, UUID me, Instant now, Map<UUID, String> names) {
        DocumentSummaryDto s = toSummary(d, me, now, names);
        List<SignatureStepDto> stepDtos = d.steps.stream()
                .sorted(Comparator.comparingInt(st -> st.order))
                .map(st -> new SignatureStepDto(
                        st.order, st.slot, st.userId.toString(), names.get(st.userId),
                        st.status, st.receivedAt, st.signedAt, Sql.shortFp(st.certFingerprint)))
                .toList();

        List<UserDto> skippedUsers = new ArrayList<>();
        if (s.isSender() && !"CANCELADO".equals(d.status) && d.slotsUsed < d.slotCapacity) {
            Set<UUID> activeOrSigned = new HashSet<>();
            for (Step st : d.steps) {
                if ("ATUAL".equals(st.status) || "PENDENTE".equals(st.status) || "ASSINADA".equals(st.status)) {
                    activeOrSigned.add(st.userId);
                }
            }
            Set<UUID> added = new HashSet<>();
            for (Step st : d.steps) {
                if ("PULADA".equals(st.status) && !activeOrSigned.contains(st.userId) && added.add(st.userId)) {
                    skippedUsers.add(new UserDto(st.userId.toString(), names.get(st.userId), st.userId.equals(me)));
                }
            }
        }

        return new DocumentDetailDto(
                s.id(), s.title(), s.status(),
                s.senderId(), s.senderName(),
                s.holderId(), s.holderName(),
                s.receivedAt(), s.daysWithUser(), s.agingLevel(),
                s.currentStep(), s.totalSteps(),
                s.canSign(), s.isSender(),
                d.createdAt, HexFormat.of().formatHex(d.sha256Original), d.slotCapacity, d.slotsUsed,
                stepDtos,
                s.isSender() && ("EM_ASSINATURA".equals(d.status) || "RECOLHIDO".equals(d.status)),
                s.isSender() && "EM_ASSINATURA".equals(d.status),
                s.isSender() && "RECOLHIDO".equals(d.status),
                s.isSender() && ("EM_ASSINATURA".equals(d.status) || "RECOLHIDO".equals(d.status)),
                skippedUsers
        );
    }
}
