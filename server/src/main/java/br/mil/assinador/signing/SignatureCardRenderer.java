package br.mil.assinador.signing;

import java.awt.Color;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Desenha o card visível de uma assinatura (estilo carimbo Gov.BR), vetorial:
 *
 * <pre>
 * ┌──────────────────────────────────┐
 * │ [brasão]  ASSINADO DIGITALMENTE  │
 * │           FULANO DE TAL          │
 * │           CPF ***.456.789-**     │
 * │           AC XYZ                 │
 * │           16/12/2026 16:20:31 -03:00
 * └──────────────────────────────────┘
 * </pre>
 *
 * O brasão vem de {@code <config-dir>/brasao.png}; sem o arquivo, desenha um quadrado branco.
 */
@Component
public class SignatureCardRenderer {

    private static final Logger log = LoggerFactory.getLogger(SignatureCardRenderer.class);

    /** Tamanho padrão do card: 4 colunas numa A4 com margens de 36 pt e 8 pt entre colunas. */
    public static final float CARD_WIDTH = 124.75f;
    public static final float CARD_HEIGHT = 56f;

    private static final ZoneId ZONE_BR = ZoneId.of("America/Sao_Paulo");
    private static final DateTimeFormatter DATA_HORA = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss xxx");

    private static final Color AZUL = new Color(0x13, 0x51, 0x9E);
    private static final Color TEXTO = new Color(0x22, 0x22, 0x22);
    private static final Color BORDA = new Color(0x9A, 0xA5, 0xB1);

    private static final PDFont BOLD = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
    private static final PDFont REGULAR = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

    public record CardData(String nome, String cpfMascarado, String emissor, Instant dataHora) {}

    private final byte[] brasao;

    public SignatureCardRenderer(@Value("${assinador.config-dir:}") String configDir) {
        this.brasao = loadBrasao(configDir);
    }

    private static byte[] loadBrasao(String configDir) {
        if (configDir == null || configDir.isBlank()) {
            return null;
        }
        Path p = Path.of(configDir, "brasao.png").toAbsolutePath().normalize();
        try {
            if (Files.isRegularFile(p)) {
                log.info("Brasão do card carregado de {}", p);
                return Files.readAllBytes(p);
            }
        } catch (IOException e) {
            log.warn("Não foi possível ler {}: {}", p, e.getMessage());
        }
        log.info("Sem brasao.png em {} — o card usará um quadrado branco.", p.getParent());
        return null;
    }

    /** Desenha o card com origem (0,0) no canto inferior esquerdo do retângulo width × height. */
    public void draw(PDDocument doc, PDPageContentStream cs, CardData card, float width, float height) throws IOException {
        float pad = 4f;

        // Moldura
        cs.setNonStrokingColor(Color.WHITE);
        cs.addRect(0, 0, width, height);
        cs.fill();
        cs.setStrokingColor(BORDA);
        cs.setLineWidth(0.6f);
        cs.addRect(0.3f, 0.3f, width - 0.6f, height - 0.6f);
        cs.stroke();

        // Brasão (mantendo a proporção) ou quadrado branco
        float brasaoBox = 22f;
        float bx = pad;
        float by = height - pad - brasaoBox;
        if (brasao != null) {
            PDImageXObject img = PDImageXObject.createFromByteArray(doc, brasao, "brasao.png");
            float scale = Math.min(brasaoBox / img.getWidth(), brasaoBox / img.getHeight());
            float w = img.getWidth() * scale;
            float h = img.getHeight() * scale;
            cs.drawImage(img, bx + (brasaoBox - w) / 2, by + (brasaoBox - h) / 2, w, h);
        } else {
            cs.setNonStrokingColor(Color.WHITE);
            cs.setStrokingColor(BORDA);
            cs.setLineWidth(0.4f);
            cs.addRect(bx, by, brasaoBox, brasaoBox);
            cs.fillAndStroke();
        }

        // Textos à direita do brasão
        float tx = bx + brasaoBox + 4f;
        float maxW = width - tx - pad;
        float y = height - pad - 6.2f;
        y = line(cs, BOLD, 6.2f, AZUL, "ASSINADO DIGITALMENTE", tx, y, maxW, 8.4f);
        y = line(cs, BOLD, 7.2f, TEXTO, card.nome(), tx, y, maxW, 8.4f);
        y = line(cs, REGULAR, 6f, TEXTO, "CPF " + card.cpfMascarado(), tx, y, maxW, 7.6f);
        y = line(cs, REGULAR, 6f, TEXTO, card.emissor(), tx, y, maxW, 7.6f);
        line(cs, REGULAR, 6f, TEXTO, DATA_HORA.format(card.dataHora().atZone(ZONE_BR)), tx, y, maxW, 7.6f);
    }

    /** Escreve uma linha reduzindo a fonte (até 4,5 pt) e, se ainda não couber, corta com reticências. */
    private static float line(PDPageContentStream cs, PDFont font, float size, Color color, String text,
                              float x, float y, float maxW, float leading) throws IOException {
        String t = text == null ? "" : text;
        float s = size;
        while (s > 4.5f && width(font, t, s) > maxW) {
            s -= 0.25f;
        }
        if (width(font, t, s) > maxW) {
            while (t.length() > 1 && width(font, t + "…", s) > maxW) {
                t = t.substring(0, t.length() - 1);
            }
            t = t + "…";
        }
        cs.beginText();
        cs.setNonStrokingColor(color);
        cs.setFont(font, s);
        cs.newLineAtOffset(x, y);
        cs.showText(t);
        cs.endText();
        return y - leading;
    }

    private static float width(PDFont font, String text, float size) throws IOException {
        return font.getStringWidth(text) / 1000f * size;
    }
}
