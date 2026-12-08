package pkcs12

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	gopkcs12 "software.sslmate.com/src/go-pkcs12"

	"assinador/agent/internal/keys"
)

// Vetores oficiais da RFC 2268 Seção 5 para validar nossa implementação de RC2.
func TestRC2RFC2268Vectors(t *testing.T) {
	vectors := []struct {
		bits  int
		key   string
		plain string
		ct    string
	}{
		{
			bits:  63,
			key:   "0000000000000000",
			plain: "0000000000000000",
			ct:    "ebb773f993278eff",
		},
		{
			bits:  64,
			key:   "ffffffffffffffff",
			plain: "ffffffffffffffff",
			ct:    "278b27e42e2f0d49",
		},
		{
			bits:  64,
			key:   "3000000000000000",
			plain: "1000000000000001",
			ct:    "30649edf9be7d2c2",
		},
		{
			bits:  128,
			key:   "88bca90e90875a7f0f79c384627bafb2",
			plain: "0000000000000000",
			ct:    "2269552ab0f85ca6",
		},
	}

	for i, v := range vectors {
		k, _ := hex.DecodeString(v.key)
		pt, _ := hex.DecodeString(v.plain)
		wantCT, _ := hex.DecodeString(v.ct)

		blk, err := newRC2Cipher(k, v.bits)
		if err != nil {
			t.Fatalf("vetor %d: newRC2Cipher erro: %v", i, err)
		}

		gotCT := make([]byte, 8)
		blk.Encrypt(gotCT, pt)
		if !bytes.Equal(gotCT, wantCT) {
			t.Fatalf("vetor %d encrypt: esperado %x, obteve %x", i, wantCT, gotCT)
		}

		gotPT := make([]byte, 8)
		blk.Decrypt(gotPT, gotCT)
		if !bytes.Equal(gotPT, pt) {
			t.Fatalf("vetor %d decrypt: esperado %x, obteve %x", i, pt, gotPT)
		}
	}
}

func TestBER2DERIndefiniteLengthAndConstructedOctetString(t *testing.T) {
	// SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { "ABC", "DEF" } }
	ber := []byte{
		0x30, 0x80,
		0x24, 0x80,
		0x04, 0x03, 'A', 'B', 'C',
		0x04, 0x03, 'D', 'E', 'F',
		0x00, 0x00,
		0x00, 0x00,
	}

	der, err := ber2der(ber)
	if err != nil {
		t.Fatalf("ber2der falhou: %v", err)
	}

	var seq struct {
		Data []byte
	}
	if err := unmarshalStrict(der, &seq); err != nil {
		t.Fatalf("asn1.Unmarshal no resultado DER falhou: %v", err)
	}
	if string(seq.Data) != "ABCDEF" {
		t.Fatalf("esperado ABCDEF, obteve %q", string(seq.Data))
	}
}

func TestDecodePKCS12DERAllEncodersAndBERIndefiniteLength(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AC Teste"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	userKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	userTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "12345678901:JOAO PEREIRA DA SILVA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	userDER, err := x509.CreateCertificate(rand.Reader, userTmpl, caCert, &userKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	userCert, _ := x509.ParseCertificate(userDER)

	const pin = "Teste@2026"

	// 1. Testa decodificação de todos os encoders padrão (Modern2023, Modern2026/PBMAC1, LegacyDES, LegacyRC2).
	encoders := map[string]*gopkcs12.Encoder{
		"Modern2023": gopkcs12.Modern2023,
		"Modern2026": gopkcs12.Modern2026,
		"LegacyDES":  gopkcs12.LegacyDES,
		"LegacyRC2":  gopkcs12.LegacyRC2,
	}
	for name, enc := range encoders {
		pfxDER, err := enc.Encode(userKey, userCert, []*x509.Certificate{caCert}, pin)
		if err != nil {
			t.Fatalf("%s encode falhou: %v", name, err)
		}

		if _, err := decodePKCS12(pfxDER, "senha-errada"); !errors.Is(err, keys.ErrInvalidPIN) {
			t.Fatalf("%s: senha errada deveria retornar ErrInvalidPIN, obteve %v", name, err)
		}

		dec, err := decodePKCS12(pfxDER, pin)
		if err != nil {
			t.Fatalf("%s: decodePKCS12 falhou: %v", name, err)
		}
		id := keys.ExtractIdentity(dec.cert)
		if id.FullName != "JOAO PEREIRA DA SILVA" || id.MaskedCPF != "***.456.789-**" {
			t.Fatalf("%s: identidade inesperada: %+v", name, id)
		}
		if len(dec.chain) != 1 {
			t.Fatalf("%s: cadeia esperada com 1 CA, obteve %d", name, len(dec.chain))
		}
		if err := keys.VerifyPrivateKeyPossession(dec.cert, dec.signer); err != nil {
			t.Fatalf("%s: prova de posse falhou: %v", name, err)
		}
	}

	// 2. Constrói um PKCS#12 real em BER com comprimento indefinido (estilo Bouncy Castle / OpenSSL / ICP-Brasil),
	// inclusive com o certificado da CA ANTES do certificado do usuário, e valida decodePKCS12.
	berP12 := buildBERIndefinitePKCS12(t, userKey, userCert, caCert, pin)
	if _, err := decodePKCS12(berP12, "senha-errada"); !errors.Is(err, keys.ErrInvalidPIN) {
		t.Fatalf("BER P12: senha errada deveria retornar ErrInvalidPIN, obteve %v", err)
	}
	decBER, err := decodePKCS12(berP12, pin)
	if err != nil {
		t.Fatalf("BER P12: decodePKCS12 falhou: %v", err)
	}
	if !bytes.Equal(decBER.cert.Raw, userCert.Raw) {
		t.Fatal("BER P12: deveria ter casado com o certificado folha do usuário, mesmo com CA vindo primeiro")
	}
	if err := keys.VerifyPrivateKeyPossession(decBER.cert, decBER.signer); err != nil {
		t.Fatalf("BER P12: prova de posse falhou: %v", err)
	}
}

// buildBERIndefinitePKCS12 monta um arquivo PKCS#12 válido em BER com comprimentos indefinidos
// (0x80...0x00 0x00) e OCTET STRING construída em blocos (0x24 0x80), reproduzindo o formato
// gerado por Bouncy Castle / Java / OpenSSL que falha em parsers DER estritos.
func buildBERIndefinitePKCS12(t *testing.T, key *rsa.PrivateKey, userCert, caCert *x509.Certificate, pin string) []byte {
	t.Helper()

	// Monta SafeContents com CA primeiro e usuário depois, usando comprimento indefinido.
	caBagDER, err := asn1.Marshal(safeBag{
		ID: oidCertBag,
		Value: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      mustMarshal(t, certBag{ID: oidCertTypeX509, Data: caCert.Raw}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	userBagDER, err := asn1.Marshal(safeBag{
		ID: oidCertBag,
		Value: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      mustMarshal(t, certBag{ID: oidCertTypeX509, Data: userCert.Raw}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyBagDER, err := asn1.Marshal(safeBag{
		ID: oidKeyBag,
		Value: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      pkcs8DER,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// SafeContents com SEQUENCE indefinida (30 80 ... 00 00)
	var scBER bytes.Buffer
	scBER.Write([]byte{0x30, 0x80})
	scBER.Write(caBagDER)
	scBER.Write(userBagDER)
	scBER.Write(keyBagDER)
	scBER.Write([]byte{0x00, 0x00})

	// ContentInfo(data) com comprimento indefinido
	var ciBER bytes.Buffer
	ciBER.Write([]byte{0x30, 0x80})
	ciBER.Write(mustMarshal(t, oidDataContentType))
	ciBER.Write([]byte{0xA0, 0x80})
	ciBER.Write(mustMarshal(t, scBER.Bytes()))
	ciBER.Write([]byte{0x00, 0x00})
	ciBER.Write([]byte{0x00, 0x00})

	// AuthenticatedSafe com SEQUENCE indefinida (30 80 ... 00 00)
	var authSafeBER bytes.Buffer
	authSafeBER.Write([]byte{0x30, 0x80})
	authSafeBER.Write(ciBER.Bytes())
	authSafeBER.Write([]byte{0x00, 0x00})

	// Calcula HMAC-SHA1 sobre os bytes exatos de authSafeBER
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	bmpPin, _ := encodeBMPString(pin)
	macKey := pkcs12KDF(sha1.New, salt, bmpPin, 2048, 3, sha1.Size)
	m := hmac.New(sha1.New, macKey)
	m.Write(authSafeBER.Bytes())
	macBytes := m.Sum(nil)

	macDER := mustMarshal(t, macData{
		Mac: digestInfo{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA1},
			Digest:    macBytes,
		},
		MacSalt:    salt,
		Iterations: 2048,
	})

	// Quebra authSafeBER em 2 chunks dentro de uma OCTET STRING construída (0x24 0x80 ... 0x00 0x00)
	mid := authSafeBER.Len() / 2
	var chunkedOctet bytes.Buffer
	chunkedOctet.Write([]byte{0x24, 0x80})
	chunkedOctet.Write(mustMarshal(t, authSafeBER.Bytes()[:mid]))
	chunkedOctet.Write(mustMarshal(t, authSafeBER.Bytes()[mid:]))
	chunkedOctet.Write([]byte{0x00, 0x00})

	// PFX PDU com comprimentos indefinidos externos (30 80 ... 00 00)
	var pfxBER bytes.Buffer
	pfxBER.Write([]byte{0x30, 0x80})
	pfxBER.Write(mustMarshal(t, 3))
	// AuthSafe ContentInfo
	pfxBER.Write([]byte{0x30, 0x80})
	pfxBER.Write(mustMarshal(t, oidDataContentType))
	pfxBER.Write([]byte{0xA0, 0x80})
	pfxBER.Write(chunkedOctet.Bytes())
	pfxBER.Write([]byte{0x00, 0x00})
	pfxBER.Write([]byte{0x00, 0x00})
	// MacData
	pfxBER.Write(macDER)
	pfxBER.Write([]byte{0x00, 0x00})

	return pfxBER.Bytes()
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
