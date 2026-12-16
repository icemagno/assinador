// Package signing monta a assinatura PAdES B-B no agente: confere o PDF preparado pelo servidor
// (leitura mínima, sem biblioteca de PDF) e gera o CMS (RFC 5652) destacado, assinado com a chave
// da sessão. O PDF em si é todo trabalhado no servidor.
package signing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"sort"
)

var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECDSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
)

// BuildCMS gera um SignedData destacado no perfil PAdES B-B sobre content (os bytes cobertos pelo
// /ByteRange). Atributos assinados: contentType, messageDigest e signingCertificateV2 — sem
// signing-time (a hora fica no /M do PDF, definida pelo servidor).
func BuildCMS(content []byte, cert *x509.Certificate, chain []*x509.Certificate, signer crypto.Signer) ([]byte, error) {
	if cert == nil || signer == nil {
		return nil, errors.New("certificado ou chave ausente")
	}
	digest := sha256.Sum256(content)
	certHash := sha256.Sum256(cert.Raw)

	serial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return nil, err
	}
	// ESSCertIDv2 (hashAlgorithm omitido: SHA-256 é o DEFAULT) com IssuerSerial.
	generalNames := seq(tlv(0xA4, cert.RawIssuer)) // GeneralNames { directoryName [4] EXPLICIT Name }
	essCertID := seq(octet(certHash[:]), seq(generalNames, serial))
	signingCertV2 := seq(seq(essCertID))

	signedAttrs := setOf(
		attribute(oidAttrContentType, mustOID(oidData)),
		attribute(oidAttrMessageDigest, octet(digest[:])),
		attribute(oidAttrSigningCertV2, signingCertV2),
	)
	// A assinatura cobre o DER do SET (tag 0x31); no SignerInfo ele vai como [0] IMPLICIT (0xA0).
	attrsDigest := sha256.Sum256(signedAttrs)

	var sigAlg []byte
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		sigAlg = seq(mustOID(oidRSAEncryption), []byte{0x05, 0x00})
	case *ecdsa.PublicKey:
		sigAlg = seq(mustOID(oidECDSAWithSHA256))
	default:
		return nil, fmt.Errorf("tipo de chave não suportado: %T", cert.PublicKey)
	}
	signature, err := signer.Sign(rand.Reader, attrsDigest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("falha ao assinar: %w", err)
	}

	sha256Alg := seq(mustOID(oidSHA256))
	signerInfo := seq(
		mustInt(1),
		seq(cert.RawIssuer, serial), // IssuerAndSerialNumber
		sha256Alg,
		tlv(0xA0, signedAttrs[headerLen(signedAttrs):]),
		sigAlg,
		octet(signature),
	)

	certs := [][]byte{cert.Raw}
	for _, c := range chain {
		if c != nil && !bytes.Equal(c.Raw, cert.Raw) {
			certs = append(certs, c.Raw)
		}
	}

	signedData := seq(
		mustInt(1),
		setOf(sha256Alg),
		seq(mustOID(oidData)), // encapContentInfo sem conteúdo (destacado)
		tlv(0xA0, setOf(certs...)[headerLen(setOf(certs...)):]),
		setOf(signerInfo),
	)
	return seq(mustOID(oidSignedData), tlv(0xA0, signedData)), nil
}

// ---------------------------------------------------------------- DER mínimo

func tlv(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	out := []byte{tag}
	out = append(out, derLen(len(body))...)
	return append(out, body...)
}

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

// headerLen devolve o tamanho do cabeçalho (tag + comprimento) de um TLV.
func headerLen(b []byte) int {
	if b[1] < 0x80 {
		return 2
	}
	return 2 + int(b[1]&0x7f)
}

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }

// setOf monta um SET OF em DER: elementos ordenados pela codificação.
func setOf(elems ...[]byte) []byte {
	sorted := make([][]byte, len(elems))
	copy(sorted, elems)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	return tlv(0x31, sorted...)
}

func octet(b []byte) []byte { return tlv(0x04, b) }

func attribute(oid asn1.ObjectIdentifier, value []byte) []byte {
	return seq(mustOID(oid), setOf(value))
}

func mustOID(oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic(err)
	}
	return b
}

func mustInt(v int) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
