package br.mil.assinador.documents;

import br.mil.assinador.documents.DocumentService.Doc;
import br.mil.assinador.documents.DocumentService.Step;
import br.mil.assinador.users.UserRecord;
import br.mil.assinador.users.UserService;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** Os 6 documentos de exemplo dos dados fictícios (ver br.mil.assinador.dev.DemoData). */
@Component
public class DemoDocuments {

    private static final ZoneId ZONE_BR = ZoneId.of("America/Sao_Paulo");

    private final DocumentService documents;
    private final UserService users;

    public DemoDocuments(DocumentService documents, UserService users) {
        this.documents = documents;
        this.users = users;
    }

    /** Passo de exemplo: quem, estado, recebido e assinado (dias atrás, hora, minuto). */
    private record S(UUID user, String status, int[] received, int[] signed) {}

    public void create(UserRecord me, Map<String, UserRecord> byCpf) {
        UUID eu = me.id();
        UUID ana = byCpf.get("11122233344").id();
        UUID bruno = byCpf.get("22233344455").id();
        UUID carlos = byCpf.get("33344455566").id();
        UUID daniela = byCpf.get("44455566677").id();
        UUID eduardo = byCpf.get("55566677788").id();

        // 1. Na pasta do usuário há 2 dias (verde), pronto para assinar.
        add("Termo_de_Recebimento_Material.pdf", "EM_ASSINATURA", ana, eu, d(2, 14, 20), d(3, 10, 0), List.of(
                new S(ana, "ASSINADA", d(3, 10, 0), d(2, 14, 18)),
                new S(eu, "ATUAL", d(2, 14, 20), null),
                new S(carlos, "PENDENTE", null, null)));

        // 2. Na pasta do usuário há 7 dias (amarelo), última etapa.
        add("Ordem_de_Servico_042.pdf", "EM_ASSINATURA", carlos, eu, d(7, 9, 45), d(9, 8, 30), List.of(
                new S(carlos, "ASSINADA", d(9, 8, 30), d(8, 16, 10)),
                new S(bruno, "ASSINADA", d(8, 16, 10), d(7, 9, 45)),
                new S(eu, "ATUAL", d(7, 9, 45), null)));

        // 3. Enviado pelo usuário, parado com Ana há 12 dias (laranja).
        add("Plano_Manutencao_Frota_2026.pdf", "EM_ASSINATURA", eu, ana, d(12, 11, 5), d(14, 15, 0), List.of(
                new S(eu, "ASSINADA", d(14, 15, 0), d(12, 11, 5)),
                new S(ana, "ATUAL", d(12, 11, 5), null),
                new S(daniela, "PENDENTE", null, null),
                new S(eduardo, "PENDENTE", null, null)));

        // 4. De outro remetente, parado com Bruno há 18 dias (vermelho).
        add("Oficio_118_Inspecao_Logistica.pdf", "EM_ASSINATURA", daniela, bruno, d(18, 16, 40), d(18, 16, 40), List.of(
                new S(bruno, "ATUAL", d(18, 16, 40), null),
                new S(eduardo, "PENDENTE", null, null)));

        // 5. Concluído do usuário (voltou à pasta dele), com uma etapa pulada.
        add("Ata_Reuniao_Comissao_Tecnica.pdf", "CONCLUIDO", eu, eu, d(1, 17, 12), d(6, 9, 0), List.of(
                new S(ana, "ASSINADA", d(6, 9, 0), d(5, 10, 30)),
                new S(eduardo, "PULADA", d(5, 10, 30), null),
                new S(daniela, "ASSINADA", d(3, 14, 0), d(1, 17, 12))));

        // 6. Recolhido pelo usuário.
        add("Convenio_Cooperacao_TI.pdf", "RECOLHIDO", eu, eu, d(3, 13, 15), d(5, 11, 20), List.of(
                new S(bruno, "ASSINADA", d(5, 11, 20), d(4, 15, 0)),
                new S(carlos, "PENDENTE", null, null),
                new S(daniela, "PENDENTE", null, null)));
    }

    private void add(String title, String status, UUID sender, UUID holder, int[] holderSince, int[] created, List<S> steps) {
        Doc doc = new Doc();
        doc.id = UUID.randomUUID();
        doc.title = title;
        doc.status = status;
        doc.senderId = sender;
        doc.holderId = holder;
        doc.holderSince = at(holderSince);
        doc.createdAt = at(created);
        doc.slotCapacity = DocumentService.DEFAULT_SLOT_CAPACITY;

        List<Step> list = new ArrayList<>();
        int slot = 0;
        for (int i = 0; i < steps.size(); i++) {
            S s = steps.get(i);
            Step st = Step.fresh(i + 1, s.user(), s.status(), s.received() == null ? null : at(s.received()));
            if ("ASSINADA".equals(s.status())) {
                st.slot = ++slot;
                st.signedAt = at(s.signed());
                st.declarationAt = st.signedAt;
                st.certificateId = users.latestCertificateOf(s.user()).orElseThrow();
            }
            list.add(st);
        }
        doc.slotsUsed = slot;
        doc.steps = list;
        documents.insertNew(doc, minimalPdf(title, doc.id.toString()));
    }

    private static int[] d(int daysAgo, int hour, int minute) {
        return new int[]{daysAgo, hour, minute};
    }

    private static Instant at(int[] t) {
        return LocalDate.now(ZONE_BR).minusDays(t[0]).atTime(LocalTime.of(t[1], t[2])).atZone(ZONE_BR).toInstant();
    }

    /** PDF mínimo de uma página, só para os exemplos. */
    static byte[] minimalPdf(String title, String docId) {
        String stream = String.format(
                "BT /F1 14 Tf 50 760 Td (%s) Tj 0 -24 Td /F1 11 Tf (ID: %s) Tj 0 -26 Td (Documento ficticio de desenvolvimento.) Tj ET",
                esc(title), esc(docId));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        List<Integer> offsets = new ArrayList<>();
        ascii(out, "%PDF-1.4\n");
        obj(out, offsets, 1, "<< /Type /Catalog /Pages 2 0 R >>");
        obj(out, offsets, 2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        obj(out, offsets, 3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>");
        obj(out, offsets, 4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
        obj(out, offsets, 5, "<< /Length " + stream.length() + " >>\nstream\n" + stream + "\nendstream");
        int xref = out.size();
        ascii(out, "xref\n0 " + (offsets.size() + 1) + "\n0000000000 65535 f \n");
        for (int off : offsets) {
            ascii(out, String.format("%010d 00000 n \n", off));
        }
        ascii(out, "trailer\n<< /Size " + (offsets.size() + 1) + " /Root 1 0 R >>\nstartxref\n" + xref + "\n%%EOF\n");
        return out.toByteArray();
    }

    private static void obj(ByteArrayOutputStream out, List<Integer> offsets, int num, String body) {
        offsets.add(out.size());
        ascii(out, num + " 0 obj\n" + body + "\nendobj\n");
    }

    private static void ascii(ByteArrayOutputStream out, String s) {
        out.writeBytes(s.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
    }
}
