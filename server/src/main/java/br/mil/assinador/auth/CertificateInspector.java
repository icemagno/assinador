package br.mil.assinador.auth;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.springframework.stereotype.Component;

@Component
public class CertificateInspector {

    private static final String OID_SAN = "2.5.29.17";
    private static final String OID_ICP_BRASIL_PF = "2.16.76.1.3.1";

    public record CertInfo(
            String fullName,
            String commonName,
            String cpf,
            String maskedCpf,
            String issuerCn,
            String serialHex,
            String fingerprintSha256,
            X509Certificate certificate
    ) {}

    public X509Certificate parseCertificatePem(String pem) {
        if (pem == null || pem.isBlank()) {
            throw new IllegalArgumentException("Certificado PEM ausente.");
        }
        try {
            byte[] der = decodePemBlock(pem, "CERTIFICATE");
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception e) {
            throw new IllegalArgumentException("Certificado X.509 inválido: " + e.getMessage(), e);
        }
    }

    public PublicKey parsePublicKeyPem(String pem, String expectedAlgorithm) {
        if (pem == null || pem.isBlank()) {
            throw new IllegalArgumentException("Chave pública PEM ausente.");
        }
        try {
            byte[] der = decodePemBlock(pem, "PUBLIC KEY");
            KeyFactory kf = KeyFactory.getInstance(expectedAlgorithm);
            return kf.generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            throw new IllegalArgumentException("Chave pública inválida: " + e.getMessage(), e);
        }
    }

    public void verifyPublicKeyMatchesCertificate(X509Certificate cert, String publicKeyPem) {
        PublicKey certPub = cert.getPublicKey();
        PublicKey sentPub = parsePublicKeyPem(publicKeyPem, certPub.getAlgorithm());
        if (!Arrays.equals(certPub.getEncoded(), sentPub.getEncoded())) {
            throw new IllegalArgumentException("A chave pública enviada não corresponde ao certificado X.509.");
        }
    }

    public void verifyChallengeSignature(X509Certificate cert, byte[] nonceBytes, byte[] signatureBytes) {
        try {
            PublicKey pub = cert.getPublicKey();
            String sigAlg = switch (pub.getAlgorithm().toUpperCase()) {
                case "RSA" -> "SHA256withRSA";
                case "EC", "ECDSA" -> "SHA256withECDSA";
                case "ED25519", "EDDSA" -> "Ed25519";
                default -> throw new IllegalArgumentException("Algoritmo de chave pública não suportado: " + pub.getAlgorithm());
            };
            Signature verifier = Signature.getInstance(sigAlg);
            verifier.initVerify(pub);
            verifier.update(nonceBytes);
            if (!verifier.verify(signatureBytes)) {
                throw new IllegalArgumentException("Assinatura do desafio criptográfico inválida.");
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Erro ao validar assinatura do desafio: " + e.getMessage(), e);
        }
    }

    public CertInfo inspect(X509Certificate cert) {
        String cn = extractCommonName(cert.getSubjectX500Principal().getEncoded());
        String issuerCn = extractCommonName(cert.getIssuerX500Principal().getEncoded());

        String[] split = splitIcpBrasilCn(cn);
        String fullName = split[0];
        String cnCpf = split[1];

        String cpf = extractIcpBrasilCpf(cert);
        if (cpf == null || cpf.isBlank()) {
            cpf = cnCpf;
        }
        if (fullName == null || fullName.isBlank()) {
            fullName = cn != null && !cn.isBlank() ? cn : cert.getSubjectX500Principal().getName();
        }

        String fp = sha256Fingerprint(cert);
        String serial = cert.getSerialNumber().toString(16).toUpperCase();

        return new CertInfo(
                fullName,
                cn == null ? "" : cn,
                cpf == null ? "" : cpf,
                maskCpf(cpf),
                issuerCn == null ? "" : issuerCn,
                serial,
                fp,
                cert
        );
    }

    private static String extractCommonName(byte[] x500Encoded) {
        X500Name x500 = X500Name.getInstance(x500Encoded);
        RDN[] rdns = x500.getRDNs(BCStyle.CN);
        if (rdns != null && rdns.length > 0 && rdns[0].getFirst() != null) {
            return IETFUtils.valueToString(rdns[0].getFirst().getValue()).trim();
        }
        return "";
    }

    // Suporta ambos os padrões ICP-Brasil: "NOME:CPF" e "CPF:NOME".
    private static String[] splitIcpBrasilCn(String cn) {
        if (cn == null || cn.isBlank()) {
            return new String[]{"", ""};
        }
        int last = cn.lastIndexOf(':');
        if (last > 0 && last < cn.length() - 1) {
            String suffix = cn.substring(last + 1).trim();
            if (is11Digits(suffix)) {
                return new String[]{cn.substring(0, last).trim(), suffix};
            }
        }
        int first = cn.indexOf(':');
        if (first > 0 && first < cn.length() - 1) {
            String prefix = cn.substring(0, first).trim();
            if (is11Digits(prefix)) {
                return new String[]{cn.substring(first + 1).trim(), prefix};
            }
        }
        return new String[]{cn.trim(), ""};
    }

    private static String extractIcpBrasilCpf(X509Certificate cert) {
        byte[] extVal = cert.getExtensionValue(OID_SAN);
        if (extVal == null) {
            return "";
        }
        try (ASN1InputStream outer = new ASN1InputStream(extVal)) {
            ASN1OctetString oct = (ASN1OctetString) outer.readObject();
            try (ASN1InputStream inner = new ASN1InputStream(oct.getOctets())) {
                ASN1Sequence seq = (ASN1Sequence) inner.readObject();
                for (int i = 0; i < seq.size(); i++) {
                    ASN1Primitive elem = seq.getObjectAt(i).toASN1Primitive();
                    if (!(elem instanceof ASN1TaggedObject tagged) || tagged.getTagNo() != 0) {
                        continue;
                    }
                    ASN1Sequence otherName = ASN1Sequence.getInstance(tagged, false);
                    if (otherName.size() < 2) {
                        continue;
                    }
                    ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(otherName.getObjectAt(0));
                    if (!OID_ICP_BRASIL_PF.equals(oid.getId())) {
                        continue;
                    }
                    ASN1TaggedObject valTag = ASN1TaggedObject.getInstance(otherName.getObjectAt(1));
                    ASN1Primitive valObj = valTag.getBaseObject().toASN1Primitive();
                    String raw;
                    if (valObj instanceof ASN1OctetString os) {
                        raw = new String(os.getOctets(), StandardCharsets.UTF_8);
                    } else if (valObj instanceof ASN1String s) {
                        raw = s.getString();
                    } else {
                        continue;
                    }
                    if (raw.length() >= 19) {
                        String candidate = raw.substring(8, 19);
                        if (is11Digits(candidate)) {
                            return candidate;
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // Se o certificado não tiver SAN ICP-Brasil PF, usa o fallback do CN.
        }
        return "";
    }

    private static boolean is11Digits(String s) {
        if (s == null || s.length() != 11) {
            return false;
        }
        for (int i = 0; i < 11; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    public static String maskCpf(String cpf) {
        if (!is11Digits(cpf)) {
            return "";
        }
        return "***." + cpf.substring(3, 6) + "." + cpf.substring(6, 9) + "-**";
    }

    private static String sha256Fingerprint(X509Certificate cert) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] sum = md.digest(cert.getEncoded());
            return HexFormat.ofDelimiter(":").withUpperCase().formatHex(sum);
        } catch (Exception e) {
            throw new IllegalStateException("Falha ao calcular fingerprint SHA-256", e);
        }
    }

    private static byte[] decodePemBlock(String pem, String expectedType) {
        String begin = "-----BEGIN " + expectedType + "-----";
        String end = "-----END " + expectedType + "-----";
        int startIdx = pem.indexOf(begin);
        int endIdx = pem.indexOf(end);
        if (startIdx < 0 || endIdx < 0 || endIdx <= startIdx) {
            throw new IllegalArgumentException("Bloco PEM " + expectedType + " malformado.");
        }
        String base64 = pem.substring(startIdx + begin.length(), endIdx).replaceAll("\\s+", "");
        return Base64.getDecoder().decode(base64);
    }
}
