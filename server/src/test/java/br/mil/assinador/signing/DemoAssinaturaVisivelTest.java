package br.mil.assinador.signing;

import static org.assertj.core.api.Assertions.assertThat;

import br.mil.assinador.auth.CertificateInspector;
import br.mil.assinador.auth.CertificateInspector.CertInfo;
import br.mil.assinador.signing.SignatureCardRenderer.CardData;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import javax.imageio.ImageIO;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.common.PDStream;
import org.apache.pdfbox.pdmodel.graphics.form.PDFormXObject;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.apache.pdfbox.rendering.PDFRenderer;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * DEMONSTRAÇÃO (não roda no mvn test normal). Assina test/jamii-compare.pdf com o .p12 do Soldado
 * Ryan em PAdES B-B, com o card visível numa página provisória acrescentada ao fim, e grava em
 * test/saida/ o PDF assinado e imagens PNG para conferência.
 *
 * <pre>mvn test -Ddemo.assinatura=true -Dtest=DemoAssinaturaVisivelTest</pre>
 *
 * Aqui tudo roda num só processo; no sistema, o CMS é montado no agente (§7.2 do plano).
 */
@EnabledIfSystemProperty(named = "demo.assinatura", matches = "true")
class DemoAssinaturaVisivelTest {

    private static final Path TEST_DIR = Path.of("..", "test");
    private static final String DECLARACAO = "Declaro que li integralmente o documento e concordo com o seu conteúdo.";

    @Test
    void assinaComCardVisivel() throws Exception {
        // 1) Chave e certificado do Soldado Ryan
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(TEST_DIR.resolve("SOLDADO RYAN12345678911.p12").toFile())) {
            ks.load(in, "ryan".toCharArray());
        }
        String alias = Collections.list(ks.aliases()).get(0);
        PrivateKey key = (PrivateKey) ks.getKey(alias, "ryan".toCharArray());
        Certificate[] chain = ks.getCertificateChain(alias);
        X509Certificate cert = (X509Certificate) chain[0];
        CertInfo info = new CertificateInspector().inspect(cert);

        // 2) Versão 1: original + página provisória, em atualização incremental (o original fica intacto)
        byte[] original = Files.readAllBytes(TEST_DIR.resolve("jamii-compare.pdf"));
        byte[] comPagina;
        int paginaAssinaturas;
        try (PDDocument doc = Loader.loadPDF(original)) {
            PDRectangle tamanho = doc.getPage(doc.getNumberOfPages() - 1).getMediaBox();
            PDPage page = new PDPage(tamanho);
            doc.addPage(page);
            paginaAssinaturas = doc.getNumberOfPages() - 1;
            doc.getDocumentCatalog().getCOSObject().setNeedToBeUpdated(true);
            doc.getPages().getCOSObject().setNeedToBeUpdated(true);
            page.getCOSObject().setNeedToBeUpdated(true);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.saveIncremental(out);
            comPagina = out.toByteArray();
        }
        assertThat(Arrays.equals(comPagina, 0, original.length, original, 0, original.length))
                .as("o original precisa ser o início do arquivo").isTrue();

        // 3) Assinatura PAdES B-B com card no slot 1 (canto superior esquerdo da página)
        Instant agora = Instant.now();
        CardData card = new CardData(info.fullName(), info.maskedCpf(), issuerCn(cert), agora);
        SignatureCardRenderer renderer = new SignatureCardRenderer("../deploy/config");

        byte[] assinado;
        try (PDDocument doc = Loader.loadPDF(comPagina)) {
            PDRectangle pg = doc.getPage(paginaAssinaturas).getMediaBox();
            PDRectangle slot1 = new PDRectangle(36, pg.getHeight() - 36 - 60 - SignatureCardRenderer.CARD_HEIGHT,
                    SignatureCardRenderer.CARD_WIDTH, SignatureCardRenderer.CARD_HEIGHT);

            PDSignature sig = new PDSignature();
            sig.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            sig.setSubFilter(COSName.getPDFName("ETSI.CAdES.detached"));
            sig.setName(info.fullName());
            sig.setReason(DECLARACAO);
            Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("America/Sao_Paulo"));
            cal.setTimeInMillis(agora.toEpochMilli());
            sig.setSignDate(cal); // vira o /M do dicionário (hora do servidor)

            SignatureOptions opts = new SignatureOptions();
            opts.setPreferredSignatureSize(32768);
            opts.setPage(paginaAssinaturas);
            opts.setVisualSignature(template(doc, paginaAssinaturas, slot1, renderer, card));

            doc.addSignature(sig, cms(key, cert, chain), opts);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.saveIncremental(out);
            opts.close();
            assinado = out.toByteArray();
        }
        assertThat(Arrays.equals(assinado, 0, comPagina.length, comPagina, 0, comPagina.length))
                .as("a assinatura só acrescenta bytes").isTrue();

        // 4) Conferência: a assinatura é válida, cobre o arquivo todo e não tem signing-time
        try (PDDocument doc = Loader.loadPDF(assinado)) {
            PDSignature sig = doc.getLastSignatureDictionary();
            int[] br = sig.getByteRange();
            assertThat((long) br[2] + br[3]).isEqualTo(assinado.length);
            CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(sig.getSignedContent(assinado)),
                    sig.getContents(assinado));
            SignerInformation si = cms.getSignerInfos().getSigners().iterator().next();
            assertThat(si.verify(new JcaSimpleSignerInfoVerifierBuilder().build(cert))).isTrue();
            assertThat(si.getSignedAttributes().get(CMSAttributes.signingTime)).isNull();
            assertThat(si.getSignedAttributes().get(PKCSObjectIdentifiers.id_aa_signingCertificateV2)).isNotNull();
            assertThat(sig.getSubFilter()).isEqualTo("ETSI.CAdES.detached");

            // 5) Imagens para conferência visual
            Path saida = TEST_DIR.resolve("saida");
            Files.createDirectories(saida);
            Files.write(saida.resolve("jamii-compare-assinado-ryan.pdf"), assinado);
            PDFRenderer r = new PDFRenderer(doc);
            BufferedImage pagina = r.renderImageWithDPI(paginaAssinaturas, 72);
            ImageIO.write(pagina, "png", saida.resolve("pagina-assinaturas.png").toFile());
            float dpi = 400;
            BufferedImage full = r.renderImageWithDPI(paginaAssinaturas, dpi);
            float k = dpi / 72f;
            int x = Math.round((36 - 6) * k);
            int y = Math.round((36 + 60 - 6) * k);
            int w = Math.round((SignatureCardRenderer.CARD_WIDTH + 12) * k);
            int h = Math.round((SignatureCardRenderer.CARD_HEIGHT + 12) * k);
            ImageIO.write(full.getSubimage(x, y, w, h), "png", saida.resolve("card-ryan-zoom.png").toFile());
            System.out.printf("Assinado: %d bytes (original %d) | página %d de %d | ByteRange %s%n",
                    assinado.length, original.length, paginaAssinaturas + 1, doc.getNumberOfPages(), Arrays.toString(br));
        }
    }

    /** Documento-modelo com o campo de assinatura e a aparência do card (padrão do PDFBox). */
    private static InputStream template(PDDocument src, int pageNum, PDRectangle rect,
                                        SignatureCardRenderer renderer, CardData card) throws Exception {
        try (PDDocument doc = new PDDocument()) {
            PDPage page = new PDPage(src.getPage(pageNum).getMediaBox());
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
                renderer.draw(doc, cs, card, rect.getWidth(), rect.getHeight());
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.save(out);
            return new ByteArrayInputStream(out.toByteArray());
        }
    }

    /** CMS PAdES B-B: contentType, messageDigest, signingCertificateV2 — SEM signing-time. */
    private static SignatureInterface cms(PrivateKey key, X509Certificate cert, Certificate[] chain) {
        return content -> {
            try {
                byte[] certHash = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
                X509CertificateHolder holder = new X509CertificateHolder(cert.getEncoded());
                ESSCertIDv2 essId = new ESSCertIDv2(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), certHash,
                        new IssuerSerial(new GeneralNames(new GeneralName(holder.getIssuer())), holder.getSerialNumber()));
                ASN1EncodableVector attrs = new ASN1EncodableVector();
                attrs.add(new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                        new DERSet(new SigningCertificateV2(new ESSCertIDv2[]{essId}))));
                DefaultSignedAttributeTableGenerator signedAttrs = new DefaultSignedAttributeTableGenerator(new AttributeTable(attrs)) {
                    @Override
                    @SuppressWarnings("rawtypes")
                    public AttributeTable getAttributes(Map params) {
                        return super.getAttributes(params).remove(CMSAttributes.signingTime);
                    }
                };
                CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
                gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build())
                        .setSignedAttributeGenerator(signedAttrs)
                        .build(new JcaContentSignerBuilder("SHA256withRSA").build(key), cert));
                gen.addCertificates(new JcaCertStore(List.of(chain)));
                return gen.generate(new CMSProcessableByteArray(content.readAllBytes()), false).getEncoded();
            } catch (Exception e) {
                throw new java.io.IOException(e);
            }
        };
    }

    private static String issuerCn(X509Certificate cert) {
        String dn = cert.getIssuerX500Principal().getName();
        for (String part : dn.split(",")) {
            if (part.trim().startsWith("CN=")) {
                return part.trim().substring(3);
            }
        }
        return dn;
    }
}
