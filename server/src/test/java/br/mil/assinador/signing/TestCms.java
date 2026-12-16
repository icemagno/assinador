package br.mil.assinador.signing;

import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;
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
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** CMS PAdES B-B para testes (no sistema real, quem monta o CMS é o agente). */
public final class TestCms {

    private TestCms() {}

    public static byte[] sign(byte[] content, PrivateKey key, X509Certificate cert, List<X509Certificate> chain,
                              boolean withSigningTime) throws Exception {
        byte[] certHash = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        X509CertificateHolder holder = new X509CertificateHolder(cert.getEncoded());
        ESSCertIDv2 essId = new ESSCertIDv2(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), certHash,
                new IssuerSerial(new GeneralNames(new GeneralName(holder.getIssuer())), holder.getSerialNumber()));
        ASN1EncodableVector attrs = new ASN1EncodableVector();
        attrs.add(new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                new DERSet(new SigningCertificateV2(new ESSCertIDv2[]{essId}))));
        DefaultSignedAttributeTableGenerator gen = new DefaultSignedAttributeTableGenerator(new AttributeTable(attrs)) {
            @Override
            @SuppressWarnings("rawtypes")
            public AttributeTable getAttributes(Map params) {
                AttributeTable t = super.getAttributes(params);
                return withSigningTime ? t : t.remove(CMSAttributes.signingTime);
            }
        };
        CMSSignedDataGenerator g = new CMSSignedDataGenerator();
        g.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build())
                .setSignedAttributeGenerator(gen)
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(key), cert));
        g.addCertificates(new JcaCertStore(chain));
        return g.generate(new CMSProcessableByteArray(content), false).getEncoded();
    }

    /** Bytes cobertos pela assinatura (o arquivo sem o /Contents). */
    public static byte[] signedContent(byte[] pdf, int[] br) {
        byte[] c = new byte[br[1] + br[3]];
        System.arraycopy(pdf, br[0], c, 0, br[1]);
        System.arraycopy(pdf, br[2], c, br[1], br[3]);
        return c;
    }
}
