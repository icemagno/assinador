//go:build windows

// Package tokentest testa o token real conectado. Só roda com ASSINADOR_TOKEN_PIN definido
// (o PIN nunca fica gravado no código).
package tokentest

import (
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/pkcs11"
	"assinador/agent/internal/keys/winstore"
)

func TestTokenAfterWindowsStore(t *testing.T) {
	pin := os.Getenv("ASSINADOR_TOKEN_PIN")
	if pin == "" {
		t.Skip("defina ASSINADOR_TOKEN_PIN")
	}
	ctx := context.Background()

	p11 := pkcs11.New(pkcs11.DefaultLibraries())
	srcs, err := p11.Discover(ctx)
	if err != nil || len(srcs) == 0 {
		t.Fatalf("token não detectado: %v", err)
	}
	t.Logf("1) token detectado: %s", srcs[0].Label)

	// 2) Mesmo caminho da aba "Certificado do Windows": abre a chave do token pelo CSP e fecha.
	if thumb := defesaThumbprint(t); thumb != "" {
		ws := winstore.New(nil)
		s, err := ws.Open(ctx, keys.KeySource{Type: keys.ProviderWindows, ID: thumb}, nil)
		t.Logf("2) abertura pelo Windows: err=%v", err)
		if s != nil {
			_ = s.Close()
		}
	}

	// 3) Login no token com PIN (uma única tentativa) e assinatura de desafio.
	sess, err := p11.Open(ctx, srcs[0], []byte(pin))
	if err != nil {
		t.Fatalf("3) login no token: %v", err)
	}
	defer sess.Close()
	signer, err := sess.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.VerifyPrivateKeyPossession(sess.Certificate(), signer); err != nil {
		t.Fatalf("3) assinatura no token: %v", err)
	}
	t.Logf("3) login e assinatura OK: %s (cadeia %d)", sess.Certificate().Subject.CommonName, len(sess.Chain()))
}

func defesaThumbprint(t *testing.T) string {
	name, _ := windows.UTF16PtrFromString("MY")
	store, err := windows.CertOpenSystemStore(0, name)
	if err != nil {
		return ""
	}
	defer windows.CertCloseStore(store, 0)
	var prev *windows.CertContext
	for {
		c, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil || c == nil {
			return ""
		}
		prev = c
		der := append([]byte(nil), unsafeSlice(c)...)
		cert, err := x509.ParseCertificate(der)
		if err == nil && !cert.IsCA && strings.Contains(cert.Issuer.CommonName, "Defesa") {
			sum := sha1.Sum(der)
			return hex.EncodeToString(sum[:])
		}
	}
}
