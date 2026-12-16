package br.mil.assinador.signing;

import br.mil.assinador.signing.SignatureCardRenderer.CardData;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Calendar;
import java.util.HexFormat;
import java.util.TimeZone;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.common.PDStream;
import org.apache.pdfbox.pdmodel.encryption.InvalidPasswordException;
import org.apache.pdfbox.pdmodel.graphics.form.PDFormXObject;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.ExternalSigningSupport;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Todo o trabalho de PDF da assinatura (o agente só monta e assina o CMS):
 * <ol>
 *   <li>{@link #withSignaturePage}: valida o upload e acrescenta a página de assinaturas (versão 1);</li>
 *   <li>{@link #prepare}: acrescenta o campo de assinatura com o card visível no próximo slot e
 *       reserva o /Contents (PAdES, ETSI.CAdES.detached, hora do servidor no /M);</li>
 *   <li>{@link #complete}: confere o CMS vindo do agente e o grava no /Contents.</li>
 * </ol>
 * Tudo em atualização incremental: o conteúdo anterior do arquivo nunca muda.
 */
@Service
public class PdfSigningService {

    /** Espaço reservado para o CMS (folga para carimbo do tempo no futuro). */
    static final int CONTENTS_SIZE = 32768;
    public static final int SLOTS_POR_PAGINA = 20;
    private static final int COLUNAS = 4;
    private static final float MARGEM = 36f;
    private static final float ESPACO_TOPO = 60f;   // reservado para o cabeçalho (a definir)
    private static final float VAO = 8f;

    /** Texto gravado no /Reason de cada assinatura (o mesmo aceito na janela do agente). */
    public static final String DECLARACAO_LEITURA =
            "Declaro que LI INTEGRALMENTE o documento e que concordo com o seu conteúdo. Estou ciente de que "
            + "esta assinatura digital tem validade jurídica e de que a alegação de não ter lido o documento "
            + "NÃO será aceita como justificativa.";

    public record Prepared(byte[] pdf, int[] byteRange) {}

    private final SignatureCardRenderer cardRenderer;

    public PdfSigningService(SignatureCardRenderer cardRenderer) {
        this.cardRenderer = cardRenderer;
    }

    // ------------------------------------------------------------------ 1. upload

    /** Valida o PDF enviado (RF10) e devolve o original + página de assinaturas em branco no fim. */
    public byte[] withSignaturePage(byte[] original) {
        try (PDDocument doc = Loader.loadPDF(original)) {
            if (doc.isEncrypted()) {
                throw bad("PDF protegido/criptografado não é aceito.");
            }
            if (!doc.getSignatureDictionaries().isEmpty()) {
                throw bad("PDF já assinado não é aceito: a página de assinaturas invalidaria as assinaturas existentes.");
            }
            if (doc.getNumberOfPages() == 0) {
                throw bad("PDF sem páginas.");
            }
            PDRectangle tamanho = doc.getPage(doc.getNumberOfPages() - 1).getMediaBox();
            PDPage page = new PDPage(new PDRectangle(tamanho.getWidth(), tamanho.getHeight()));
            doc.addPage(page);
            doc.getDocumentCatalog().getCOSObject().setNeedToBeUpdated(true);
            doc.getPages().getCOSObject().setNeedToBeUpdated(true);
            page.getCOSObject().setNeedToBeUpdated(true);
            ByteArrayOutputStream out = new ByteArrayOutputStream(original.length + 4096);
            doc.saveIncremental(out);
            byte[] result = out.toByteArray();
            requirePrefix(result, original);
            return result;
        } catch (InvalidPasswordException e) {
            throw bad("PDF protegido por senha não é aceito.");
        } catch (ResponseStatusException e) {
            throw e;
        } catch (IOException | RuntimeException e) {
            throw bad("PDF inválido ou corrompido: " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------ 2. prepare

    public Prepared prepare(byte[] current, int slot, CardData card, String signerName) {
        try (PDDocument doc = Loader.loadPDF(current)) {
            int pageIdx = doc.getNumberOfPages() - 1;      // a página de assinaturas é sempre a última
            PDRectangle rect = slotRect(doc.getPage(pageIdx).getMediaBox(), slot);

            PDSignature sig = new PDSignature();
            sig.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            sig.setSubFilter(COSName.getPDFName("ETSI.CAdES.detached"));
            sig.setName(signerName);
            sig.setReason(DECLARACAO_LEITURA);
            Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("America/Sao_Paulo"));
            cal.setTimeInMillis(card.dataHora().toEpochMilli());
            sig.setSignDate(cal);                           // /M = hora do servidor

            byte[] prepared;
            try (SignatureOptions opts = new SignatureOptions()) {
                opts.setPreferredSignatureSize(CONTENTS_SIZE);
                opts.setPage(pageIdx);
                opts.setVisualSignature(template(doc, pageIdx, rect, card));
                doc.addSignature(sig, opts);
                ByteArrayOutputStream out = new ByteArrayOutputStream(current.length + CONTENTS_SIZE * 2 + 16384);
                ExternalSigningSupport ext = doc.saveIncrementalForExternalSigning(out);
                ext.setSignature(new byte[0]);              // /Contents fica reservado (zeros)
                prepared = out.toByteArray();
            }
            requirePrefix(prepared, current);
            int[] br = byteRange(prepared);
            return new Prepared(prepared, br);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (IOException | RuntimeException e) {
            throw new IllegalStateException("Falha ao preparar a assinatura: " + e.getMessage(), e);
        }
    }

    /** Posição do slot (1..20) na página de assinaturas: 4 colunas, de cima para baixo. */
    static PDRectangle slotRect(PDRectangle page, int slot) {
        int col = (slot - 1) % COLUNAS;
        int row = (slot - 1) / COLUNAS;
        float w = (page.getWidth() - 2 * MARGEM - (COLUNAS - 1) * VAO) / COLUNAS;
        float h = SignatureCardRenderer.CARD_HEIGHT;
        float x = MARGEM + col * (w + VAO);
        float y = page.getHeight() - MARGEM - ESPACO_TOPO - h - row * (h + VAO);
        return new PDRectangle(page.getLowerLeftX() + x, page.getLowerLeftY() + y, w, h);
    }

    // ------------------------------------------------------------------ 3. complete

    /**
     * Confere o CMS (assinatura válida sobre o ByteRange, feita pelo certificado esperado, perfil
     * PAdES B-B) e o grava no /Contents reservado. Devolve o PDF assinado.
     */
    public byte[] complete(byte[] prepared, byte[] cmsBytes, X509Certificate expectedCert) {
        int[] br = byteRange(prepared);
        byte[] content = new byte[br[1] + br[3]];
        System.arraycopy(prepared, br[0], content, 0, br[1]);
        System.arraycopy(prepared, br[2], content, br[1], br[3]);

        try {
            CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(content), cmsBytes);
            if (cms.getSignerInfos().size() != 1) {
                throw bad("O CMS deve ter exatamente um signatário.");
            }
            SignerInformation si = cms.getSignerInfos().getSigners().iterator().next();
            X509CertificateHolder holder = new X509CertificateHolder(expectedCert.getEncoded());
            if (!si.getSID().match(holder)) {
                throw bad("O CMS não foi assinado pelo certificado do usuário.");
            }
            if (!si.verify(new JcaSimpleSignerInfoVerifierBuilder().build(expectedCert))) {
                throw bad("Assinatura CMS inválida.");
            }
            AttributeTable attrs = si.getSignedAttributes();
            if (attrs == null || attrs.get(CMSAttributes.signingTime) != null) {
                throw bad("CMS fora do perfil PAdES B-B (signing-time não é permitido).");
            }
            Attribute scv2 = attrs.get(PKCSObjectIdentifiers.id_aa_signingCertificateV2);
            if (scv2 == null || !signingCertMatches(scv2, expectedCert)) {
                throw bad("CMS sem signingCertificateV2 correspondente ao certificado.");
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw bad("CMS inválido: " + e.getMessage());
        }

        String hex = HexFormat.of().withUpperCase().formatHex(cmsBytes);
        int gap = br[2] - br[1] - 2;
        if (prepared[br[1]] != '<' || prepared[br[2] - 1] != '>' || hex.length() > gap) {
            throw bad("CMS maior que o espaço reservado no PDF.");
        }
        byte[] signed = prepared.clone();
        byte[] hb = hex.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(hb, 0, signed, br[1] + 1, hb.length);

        try (PDDocument check = Loader.loadPDF(signed)) {
            if (check.getLastSignatureDictionary() == null) {
                throw new IllegalStateException("assinatura não encontrada no PDF final");
            }
        } catch (IOException e) {
            throw new IllegalStateException("PDF final inválido: " + e.getMessage(), e);
        }
        return signed;
    }

    private static boolean signingCertMatches(Attribute scv2, X509Certificate cert) throws Exception {
        byte[] expected = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        for (ASN1Encodable v : scv2.getAttrValues()) {
            for (ESSCertIDv2 id : SigningCertificateV2.getInstance(v).getCerts()) {
                if (Arrays.equals(id.getCertHash(), expected)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** /ByteRange da última assinatura, conferido: cobre o arquivo todo menos o /Contents. */
    static int[] byteRange(byte[] pdf) {
        try (PDDocument doc = Loader.loadPDF(pdf)) {
            PDSignature sig = doc.getLastSignatureDictionary();
            int[] br = sig == null ? null : sig.getByteRange();
            if (br == null || br.length != 4 || br[0] != 0 || br[1] <= 0 || br[2] <= br[1]
                    || (long) br[2] + br[3] != pdf.length) {
                throw new IllegalStateException("ByteRange inválido");
            }
            return br;
        } catch (IOException e) {
            throw new IllegalStateException("PDF preparado inválido: " + e.getMessage(), e);
        }
    }

    private static void requirePrefix(byte[] result, byte[] base) {
        if (result.length <= base.length || !Arrays.equals(result, 0, base.length, base, 0, base.length)) {
            throw new IllegalStateException("A gravação incremental alteraria o conteúdo existente do PDF.");
        }
    }

    /** Documento-modelo com o campo de assinatura e a aparência do card (padrão do PDFBox). */
    private InputStream template(PDDocument src, int pageIdx, PDRectangle rect, CardData card) throws IOException {
        try (PDDocument doc = new PDDocument()) {
            PDPage page = new PDPage(src.getPage(pageIdx).getMediaBox());
            doc.addPage(page);
            PDAcroForm acroForm = new PDAcroForm(doc);
            doc.getDocumentCatalog().setAcroForm(acroForm);
            PDSignatureField field = new PDSignatureField(acroForm);
            PDAnnotationWidget widget = field.getWidgets().get(0);
            acroForm.setSignaturesExist(true);
            acroForm.setAppendOnly(true);
            acroForm.getCOSObject().setDirect(true);
            acroForm.getFields().add(field);
            widget.setRectangle(rect);

            PDFormXObject form = new PDFormXObject(new PDStream(doc));
            form.setResources(new PDResources());
            form.setFormType(1);
            form.setBBox(new PDRectangle(rect.getWidth(), rect.getHeight()));
            PDAppearanceDictionary appearance = new PDAppearanceDictionary();
            appearance.getCOSObject().setDirect(true);
            PDAppearanceStream as = new PDAppearanceStream(form.getCOSObject());
            appearance.setNormalAppearance(as);
            widget.setAppearance(appearance);
            try (PDPageContentStream cs = new PDPageContentStream(doc, as)) {
                cardRenderer.draw(doc, cs, card, rect.getWidth(), rect.getHeight());
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.save(out);
            return new ByteArrayInputStream(out.toByteArray());
        }
    }

    private static ResponseStatusException bad(String msg) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, msg);
    }
}
