package br.mil.assinador.documents;

import br.mil.assinador.documents.DocumentDtos.DocumentDetailDto;
import br.mil.assinador.documents.DocumentDtos.DocumentSummaryDto;
import br.mil.assinador.documents.DocumentDtos.SignatureStepDto;
import br.mil.assinador.documents.DocumentDtos.TreeFolderDto;
import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import br.mil.assinador.documents.DocumentDtos.UserDto;
import br.mil.assinador.users.UserRecord;
import br.mil.assinador.users.UserService;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Serviço de documentos e fluxo sequencial (em memória nesta fase sem banco de dados,
 * fornecendo a árvore oficial ao agente local).
 */
@Service
public class DocumentService {

    private static final Logger log = LoggerFactory.getLogger(DocumentService.class);
    private static final int DEFAULT_SLOT_CAPACITY = 20;
    private static final ZoneId ZONE_BR = ZoneId.of("America/Sao_Paulo");

    private final UserService userService;
    private final Map<String, StoredDoc> docs = new ConcurrentHashMap<>();
    private final AtomicInteger docSeq = new AtomicInteger(100);
    private volatile boolean seededForAgent = false;

    public DocumentService(UserService userService) {
        this.userService = userService;
    }

    public record DownloadedPdf(String filename, byte[] bytes) {}

    private static class MutableStep {
        int order;
        Integer slot;
        String userId;
        String status;
        Instant receivedAt;
        Instant signedAt;
        String certFingerprint;

        MutableStep(int order, Integer slot, String userId, String status, Instant receivedAt, Instant signedAt, String fp) {
            this.order = order;
            this.slot = slot;
            this.userId = userId;
            this.status = status;
            this.receivedAt = receivedAt;
            this.signedAt = signedAt;
            this.certFingerprint = fp;
        }
    }

    private static class StoredDoc {
        String id;
        String title;
        String status;
        String senderId;
        String holderId;
        Instant holderSince;
        Instant createdAt;
        int slotCapacity;
        int slotsUsed;
        byte[] pdfBytes;
        String sha256;
        List<MutableStep> steps;
    }

    public synchronized void ensureExampleTreeSeeded(UserRecord authenticatedUser) {
        if (seededForAgent) {
            return;
        }
        seededForAgent = true;

        LocalDate today = LocalDate.now(ZONE_BR);
        java.util.function.Function<int[], Instant> daysAgo = arr ->
                today.minusDays(arr[0]).atTime(LocalTime.of(arr[1], arr[2])).atZone(ZONE_BR).toInstant();

        // 1. Na pasta do usuário autenticado há 2 dias (verde 🟢), pronto para assinar.
        Instant t1Rec = daysAgo.apply(new int[]{2, 14, 20});
        Instant t1Signed = daysAgo.apply(new int[]{2, 14, 18});
        addSeedDoc("DOC-2026-001", "Termo_de_Recebimento_Material.pdf", "EM_ASSINATURA",
                "usr-ana", authenticatedUser.id(), t1Rec, daysAgo.apply(new int[]{3, 10, 0}), 1,
                List.of(
                        new MutableStep(1, 1, "usr-ana", "ASSINADA", daysAgo.apply(new int[]{3, 10, 0}), t1Signed, "4A:11:9C:…:E2:01"),
                        new MutableStep(2, null, authenticatedUser.id(), "ATUAL", t1Rec, null, null),
                        new MutableStep(3, null, "usr-carlos", "PENDENTE", null, null, null)
                ));

        // 2. Na pasta do usuário autenticado há 7 dias (amarelo 🟡), última etapa.
        Instant t2Rec = daysAgo.apply(new int[]{7, 9, 45});
        addSeedDoc("DOC-2026-002", "Ordem_de_Servico_042.pdf", "EM_ASSINATURA",
                "usr-carlos", authenticatedUser.id(), t2Rec, daysAgo.apply(new int[]{9, 8, 30}), 2,
                List.of(
                        new MutableStep(1, 1, "usr-carlos", "ASSINADA", daysAgo.apply(new int[]{9, 8, 30}), daysAgo.apply(new int[]{8, 16, 10}), "91:08:FA:…:44:7B"),
                        new MutableStep(2, 2, "usr-bruno", "ASSINADA", daysAgo.apply(new int[]{8, 16, 10}), t2Rec, "7C:22:0F:…:11:9A"),
                        new MutableStep(3, null, authenticatedUser.id(), "ATUAL", t2Rec, null, null)
                ));

        // 3. Enviado PELO usuário autenticado, parado com Ana Souza há 12 dias (laranja 🟠).
        Instant t3Rec = daysAgo.apply(new int[]{12, 11, 5});
        addSeedDoc("DOC-2026-003", "Plano_Manutencao_Frota_2026.pdf", "EM_ASSINATURA",
                authenticatedUser.id(), "usr-ana", t3Rec, daysAgo.apply(new int[]{14, 15, 0}), 1,
                List.of(
                        new MutableStep(1, 1, authenticatedUser.id(), "ASSINADA", daysAgo.apply(new int[]{14, 15, 0}), t3Rec, shortFp(authenticatedUser.certFingerprint())),
                        new MutableStep(2, null, "usr-ana", "ATUAL", t3Rec, null, null),
                        new MutableStep(3, null, "usr-daniela", "PENDENTE", null, null, null),
                        new MutableStep(4, null, "usr-eduardo", "PENDENTE", null, null, null)
                ));

        // 4. De outro remetente, parado com Bruno Reis há 18 dias (vermelho 🔴).
        Instant t4Rec = daysAgo.apply(new int[]{18, 16, 40});
        addSeedDoc("DOC-2026-004", "Oficio_118_Inspecao_Logistica.pdf", "EM_ASSINATURA",
                "usr-daniela", "usr-bruno", t4Rec, t4Rec, 0,
                List.of(
                        new MutableStep(1, null, "usr-bruno", "ATUAL", t4Rec, null, null),
                        new MutableStep(2, null, "usr-eduardo", "PENDENTE", null, null, null)
                ));

        // 5. Concluído do usuário autenticado (voltou à pasta dele), com 1 etapa pulada.
        Instant t5Done = daysAgo.apply(new int[]{1, 17, 12});
        addSeedDoc("DOC-2026-005", "Ata_Reuniao_Comissao_Tecnica.pdf", "CONCLUIDO",
                authenticatedUser.id(), authenticatedUser.id(), t5Done, daysAgo.apply(new int[]{6, 9, 0}), 2,
                List.of(
                        new MutableStep(1, 1, "usr-ana", "ASSINADA", daysAgo.apply(new int[]{6, 9, 0}), daysAgo.apply(new int[]{5, 10, 30}), "4A:11:9C:…:E2:01"),
                        new MutableStep(2, null, "usr-eduardo", "PULADA", daysAgo.apply(new int[]{5, 10, 30}), null, null),
                        new MutableStep(3, 2, "usr-daniela", "ASSINADA", daysAgo.apply(new int[]{3, 14, 0}), t5Done, "5E:90:B1:…:3D:88")
                ));

        // 6. Recolhido pelo usuário autenticado.
        Instant t6Rec = daysAgo.apply(new int[]{3, 13, 15});
        addSeedDoc("DOC-2026-006", "Convenio_Cooperacao_TI.pdf", "RECOLHIDO",
                authenticatedUser.id(), authenticatedUser.id(), t6Rec, daysAgo.apply(new int[]{5, 11, 20}), 1,
                List.of(
                        new MutableStep(1, 1, "usr-bruno", "ASSINADA", daysAgo.apply(new int[]{5, 11, 20}), daysAgo.apply(new int[]{4, 15, 0}), "7C:22:0F:…:11:9A"),
                        new MutableStep(2, null, "usr-carlos", "PENDENTE", null, null, null),
                        new MutableStep(3, null, "usr-daniela", "PENDENTE", null, null, null)
                ));

        log.info("Árvore inicial de exemplo criada no backend ({} documentos) vinculada ao usuário '{}'.",
                docs.size(), authenticatedUser.fullName());
    }

    private void addSeedDoc(String id, String title, String status, String senderId, String holderId,
                            Instant holderSince, Instant createdAt, int slotsUsed, List<MutableStep> steps) {
        StoredDoc d = new StoredDoc();
        d.id = id;
        d.title = title;
        d.status = status;
        d.senderId = senderId;
        d.holderId = holderId;
        d.holderSince = holderSince;
        d.createdAt = createdAt;
        d.slotCapacity = DEFAULT_SLOT_CAPACITY;
        d.slotsUsed = slotsUsed;
        d.steps = new ArrayList<>(steps);
        d.pdfBytes = buildMinimalPdf(title, id, userName(senderId));
        d.sha256 = sha256Hex(d.pdfBytes);
        docs.put(id, d);
    }

    public List<UserDto> listUsers(String currentUserId) {
        return userService.listAllSorted().stream()
                .map(u -> new UserDto(u.id(), u.fullName(), u.id().equals(currentUserId)))
                .toList();
    }

    public synchronized TreeResponseDto getTree(String currentUserId) {
        Instant now = Instant.now();
        List<UserRecord> users = userService.listAllSorted();

        Map<String, List<DocumentSummaryDto>> byHolder = new HashMap<>();
        for (StoredDoc d : docs.values()) {
            DocumentSummaryDto sum = toSummary(d, currentUserId, now);
            byHolder.computeIfAbsent(d.holderId, k -> new ArrayList<>()).add(sum);
        }
        for (List<DocumentSummaryDto> list : byHolder.values()) {
            list.sort(Comparator.comparing(DocumentSummaryDto::receivedAt).reversed());
        }

        List<TreeFolderDto> folders = new ArrayList<>(users.size());
        for (UserRecord u : users) {
            UserDto ud = new UserDto(u.id(), u.fullName(), u.id().equals(currentUserId));
            folders.add(new TreeFolderDto(ud, byHolder.getOrDefault(u.id(), List.of())));
        }

        log.info("Árvore enviada ao agente local (usuário='{}', pastas={}, documentos={}).",
                userName(currentUserId), folders.size(), docs.size());
        return new TreeResponseDto(currentUserId, now, folders);
    }

    public synchronized DocumentDetailDto getDocument(String docId, String currentUserId) {
        StoredDoc d = requireDoc(docId);
        return toDetail(d, currentUserId, Instant.now());
    }

    public synchronized DownloadedPdf getContent(String docId) {
        StoredDoc d = requireDoc(docId);
        return new DownloadedPdf(d.title, d.pdfBytes.clone());
    }

    public synchronized DocumentDetailDto createDocument(String currentUserId, String title, byte[] pdfBytes, List<String> signerIds) {
        if (pdfBytes == null || pdfBytes.length < 5
                || !(pdfBytes[0] == '%' && pdfBytes[1] == 'P' && pdfBytes[2] == 'D' && pdfBytes[3] == 'F' && pdfBytes[4] == '-')) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Arquivo inválido: apenas documentos PDF válidos (%PDF-) são aceitos.");
        }
        String cleanTitle = (title == null || title.isBlank()) ? "documento.pdf" : title.trim();
        if (!cleanTitle.toLowerCase().endsWith(".pdf")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Apenas arquivos com extensão .pdf são aceitos.");
        }
        if (signerIds == null || signerIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Selecione ao menos um signatário.");
        }

        Instant now = Instant.now();
        Set<String> seen = new HashSet<>();
        List<MutableStep> steps = new ArrayList<>(signerIds.size());
        for (int i = 0; i < signerIds.size(); i++) {
            String sid = signerIds.get(i);
            if (userService.findById(sid).isEmpty() || !seen.add(sid)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Lista de signatários inválida ou com repetição.");
            }
            steps.add(new MutableStep(
                    i + 1,
                    null,
                    sid,
                    i == 0 ? "ATUAL" : "PENDENTE",
                    i == 0 ? now : null,
                    null,
                    null
            ));
        }

        int num = docSeq.incrementAndGet();
        String id = String.format("DOC-%d-%03d", LocalDate.now(ZONE_BR).getYear(), num);

        int capacity = Math.max(DEFAULT_SLOT_CAPACITY,
                ((steps.size() + DEFAULT_SLOT_CAPACITY - 1) / DEFAULT_SLOT_CAPACITY) * DEFAULT_SLOT_CAPACITY);

        StoredDoc d = new StoredDoc();
        d.id = id;
        d.title = cleanTitle;
        d.status = "EM_ASSINATURA";
        d.senderId = currentUserId;
        d.holderId = steps.get(0).userId;
        d.holderSince = now;
        d.createdAt = now;
        d.slotCapacity = capacity;
        d.slotsUsed = 0;
        d.pdfBytes = pdfBytes.clone();
        d.sha256 = sha256Hex(d.pdfBytes);
        d.steps = steps;
        docs.put(id, d);

        log.info("Documento criado via agente: id={} | titulo='{}' | remetente='{}' | detentor='{}' | etapas={}",
                id, cleanTitle, userName(currentUserId), userName(d.holderId), steps.size());
        return toDetail(d, currentUserId, now);
    }

    public synchronized DocumentDetailDto signDocument(String docId, String currentUserId, String certFingerprint) {
        StoredDoc d = requireDoc(docId);
        if (!"EM_ASSINATURA".equals(d.status) || !currentUserId.equals(d.holderId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Apenas o detentor atual da vez pode assinar este documento.");
        }
        if (d.slotsUsed >= d.slotCapacity) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Limite de slots da página de assinaturas atingido.");
        }
        MutableStep cur = findCurrentStep(d);
        if (cur == null || !currentUserId.equals(cur.userId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Etapa atual não pertence ao usuário autenticado.");
        }

        Instant now = Instant.now();
        d.slotsUsed++;
        cur.status = "ASSINADA";
        cur.slot = d.slotsUsed;
        cur.signedAt = now;
        cur.certFingerprint = shortFp(certFingerprint);

        advanceOrComplete(d, now);
        log.info("Assinatura registrada no backend: doc={} ('{}') | signatario='{}' | novo_status={} | novo_detentor='{}'",
                d.id, d.title, userName(currentUserId), d.status, userName(d.holderId));
        return toDetail(d, currentUserId, now);
    }

    public synchronized DocumentDetailDto cancelDocument(String docId, String currentUserId) {
        StoredDoc d = requireSender(docId, currentUserId);
        if (!"EM_ASSINATURA".equals(d.status) && !"RECOLHIDO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Documento não pode ser cancelado no estado atual.");
        }
        Instant now = Instant.now();
        for (MutableStep s : d.steps) {
            if ("ATUAL".equals(s.status) || "PENDENTE".equals(s.status)) {
                s.status = "CANCELADA";
            }
        }
        d.status = "CANCELADO";
        d.holderId = d.senderId;
        d.holderSince = now;
        log.info("Fluxo cancelado pelo remetente '{}': doc={} ('{}')", userName(currentUserId), d.id, d.title);
        return toDetail(d, currentUserId, now);
    }

    public synchronized DocumentDetailDto recallDocument(String docId, String currentUserId) {
        StoredDoc d = requireSender(docId, currentUserId);
        if (!"EM_ASSINATURA".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Apenas documentos em assinatura podem ser recolhidos.");
        }
        Instant now = Instant.now();
        MutableStep cur = findCurrentStep(d);
        if (cur != null) {
            cur.status = "PENDENTE";
        }
        d.status = "RECOLHIDO";
        d.holderId = d.senderId;
        d.holderSince = now;
        log.info("Documento recolhido pelo remetente '{}': doc={} ('{}')", userName(currentUserId), d.id, d.title);
        return toDetail(d, currentUserId, now);
    }

    public synchronized DocumentDetailDto resendDocument(String docId, String currentUserId) {
        StoredDoc d = requireSender(docId, currentUserId);
        if (!"RECOLHIDO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Apenas documentos recolhidos podem ser reenviados.");
        }
        Instant now = Instant.now();
        MutableStep next = findNextPendingStep(d);
        if (next == null) {
            d.status = "CONCLUIDO";
            d.holderId = d.senderId;
            d.holderSince = now;
        } else {
            next.status = "ATUAL";
            next.receivedAt = now;
            d.status = "EM_ASSINATURA";
            d.holderId = next.userId;
            d.holderSince = now;
        }
        log.info("Documento reenviado pelo remetente '{}': doc={} → detentor='{}'",
                userName(currentUserId), d.id, userName(d.holderId));
        return toDetail(d, currentUserId, now);
    }

    public synchronized DocumentDetailDto forwardDocument(String docId, String currentUserId) {
        StoredDoc d = requireSender(docId, currentUserId);
        if (!"EM_ASSINATURA".equals(d.status) && !"RECOLHIDO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Não é possível encaminhar no estado atual.");
        }
        Instant now = Instant.now();
        MutableStep target = findCurrentStep(d);
        if (target == null) {
            target = findNextPendingStep(d);
        }
        if (target == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Não há etapa ativa ou pendente para pular.");
        }
        target.status = "PULADA";
        advanceOrComplete(d, now);
        log.info("Etapa pulada pelo remetente '{}': doc={} → status={} | detentor='{}'",
                userName(currentUserId), d.id, d.status, userName(d.holderId));
        return toDetail(d, currentUserId, now);
    }

    public synchronized DocumentDetailDto reinviteSkipped(String docId, String currentUserId, String targetUserId) {
        StoredDoc d = requireSender(docId, currentUserId);
        if ("CANCELADO".equals(d.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Documento cancelado não pode ser reenviado.");
        }
        if (d.slotsUsed >= d.slotCapacity) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Limite de slots atingido.");
        }
        if (userService.findById(targetUserId).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Usuário informado não encontrado.");
        }

        boolean hasSkipped = false;
        for (MutableStep s : d.steps) {
            if (s.userId.equals(targetUserId)) {
                if ("PULADA".equals(s.status)) {
                    hasSkipped = true;
                } else if ("ATUAL".equals(s.status) || "PENDENTE".equals(s.status) || "ASSINADA".equals(s.status)) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "Este usuário já possui etapa ativa ou assinada.");
                }
            }
        }
        if (!hasSkipped) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Signatário não possui etapa pulada neste documento.");
        }

        Instant now = Instant.now();
        MutableStep newStep = new MutableStep(d.steps.size() + 1, null, targetUserId, "PENDENTE", null, null, null);
        if ("CONCLUIDO".equals(d.status) || "RECOLHIDO".equals(d.status)) {
            newStep.status = "ATUAL";
            newStep.receivedAt = now;
            d.steps.add(newStep);
            d.status = "EM_ASSINATURA";
            d.holderId = targetUserId;
            d.holderSince = now;
        } else {
            d.steps.add(newStep);
        }

        log.info("Signatário pulado '{}' reincluído por '{}' no doc={}.",
                userName(targetUserId), userName(currentUserId), d.id);
        return toDetail(d, currentUserId, now);
    }

    private void advanceOrComplete(StoredDoc d, Instant now) {
        MutableStep next = findNextPendingStep(d);
        if (next != null) {
            next.status = "ATUAL";
            next.receivedAt = now;
            d.status = "EM_ASSINATURA";
            d.holderId = next.userId;
            d.holderSince = now;
        } else {
            d.status = "CONCLUIDO";
            d.holderId = d.senderId;
            d.holderSince = now;
        }
    }

    private StoredDoc requireDoc(String docId) {
        StoredDoc d = docs.get(docId);
        if (d == null) {
            throw new NoSuchElementException("Documento não encontrado: " + docId);
        }
        return d;
    }

    private StoredDoc requireSender(String docId, String currentUserId) {
        StoredDoc d = requireDoc(docId);
        if (!currentUserId.equals(d.senderId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Apenas o remetente pode executar esta ação.");
        }
        return d;
    }

    private MutableStep findCurrentStep(StoredDoc d) {
        return d.steps.stream().filter(s -> "ATUAL".equals(s.status)).findFirst().orElse(null);
    }

    private MutableStep findNextPendingStep(StoredDoc d) {
        return d.steps.stream().filter(s -> "PENDENTE".equals(s.status)).findFirst().orElse(null);
    }

    private DocumentSummaryDto toSummary(StoredDoc d, String currentUserId, Instant now) {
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
        for (MutableStep s : d.steps) {
            if ("ATUAL".equals(s.status)) curStep = s.order;
            if ("ASSINADA".equals(s.status)) signed++;
        }
        if (curStep == 0) curStep = signed;

        boolean isSender = d.senderId.equals(currentUserId);
        boolean canSign = "EM_ASSINATURA".equals(d.status) && d.holderId.equals(currentUserId);

        return new DocumentSummaryDto(
                d.id, d.title, d.status,
                d.senderId, userName(d.senderId),
                d.holderId, userName(d.holderId),
                d.holderSince, days, aging,
                curStep, d.steps.size(),
                canSign, isSender
        );
    }

    private DocumentDetailDto toDetail(StoredDoc d, String currentUserId, Instant now) {
        DocumentSummaryDto s = toSummary(d, currentUserId, now);
        List<SignatureStepDto> stepDtos = d.steps.stream()
                .map(st -> new SignatureStepDto(
                        st.order, st.slot, st.userId, userName(st.userId),
                        st.status, st.receivedAt, st.signedAt, st.certFingerprint))
                .toList();

        List<UserDto> skippedUsers = new ArrayList<>();
        if (s.isSender() && !"CANCELADO".equals(d.status) && d.slotsUsed < d.slotCapacity) {
            Set<String> activeOrSigned = new HashSet<>();
            for (MutableStep st : d.steps) {
                if ("ATUAL".equals(st.status) || "PENDENTE".equals(st.status) || "ASSINADA".equals(st.status)) {
                    activeOrSigned.add(st.userId);
                }
            }
            Set<String> added = new HashSet<>();
            for (MutableStep st : d.steps) {
                if ("PULADA".equals(st.status) && !activeOrSigned.contains(st.userId) && added.add(st.userId)) {
                    userService.findById(st.userId).ifPresent(u ->
                            skippedUsers.add(new UserDto(u.id(), u.fullName(), u.id().equals(currentUserId))));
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
                d.createdAt, d.sha256, d.slotCapacity, d.slotsUsed,
                stepDtos,
                s.isSender() && ("EM_ASSINATURA".equals(d.status) || "RECOLHIDO".equals(d.status)),
                s.isSender() && "EM_ASSINATURA".equals(d.status),
                s.isSender() && "RECOLHIDO".equals(d.status),
                s.isSender() && ("EM_ASSINATURA".equals(d.status) || "RECOLHIDO".equals(d.status)),
                skippedUsers
        );
    }

    private String userName(String userId) {
        return userService.findById(userId).map(UserRecord::fullName).orElse(userId);
    }

    private static String shortFp(String fp) {
        if (fp == null || fp.length() <= 17) return fp;
        return fp.substring(0, 11) + "…" + fp.substring(fp.length() - 5);
    }

    private static String sha256Hex(byte[] data) {
        try {
            byte[] sum = MessageDigest.getInstance("SHA-256").digest(data);
            return HexFormat.of().formatHex(sum);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] buildMinimalPdf(String title, String docId, String sender) {
        String stream = String.format(
                "BT /F1 14 Tf 50 760 Td (%s) Tj 0 -24 Td /F1 11 Tf (ID: %s) Tj 0 -18 Td (Remetente: %s) Tj 0 -26 Td (Documento servido pelo backend Java Spring Boot.) Tj ET",
                escapePdf(title), escapePdf(docId), escapePdf(sender));

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeAscii(out, "%PDF-1.4\n");
        List<Integer> offsets = new ArrayList<>();
        writePdfObj(out, offsets, 1, "<< /Type /Catalog /Pages 2 0 R >>");
        writePdfObj(out, offsets, 2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        writePdfObj(out, offsets, 3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>");
        writePdfObj(out, offsets, 4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
        writePdfObj(out, offsets, 5, "<< /Length " + stream.length() + " >>\nstream\n" + stream + "\nendstream");

        int xref = out.size();
        writeAscii(out, "xref\n0 " + (offsets.size() + 1) + "\n0000000000 65535 f \n");
        for (int off : offsets) {
            writeAscii(out, String.format("%010d 00000 n \n", off));
        }
        writeAscii(out, "trailer\n<< /Size " + (offsets.size() + 1) + " /Root 1 0 R >>\nstartxref\n" + xref + "\n%%EOF\n");
        return out.toByteArray();
    }

    private static void writePdfObj(ByteArrayOutputStream out, List<Integer> offsets, int num, String body) {
        offsets.add(out.size());
        writeAscii(out, num + " 0 obj\n" + body + "\nendobj\n");
    }

    private static void writeAscii(ByteArrayOutputStream out, String s) {
        out.writeBytes(s.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static String escapePdf(String s) {
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
    }
}
