//go:build windows

package winstore

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"assinador/agent/internal/keys"
)

// TestStoreOpenAndSign abre pelo repositório do Windows os certificados pessoais com
// chave (exceto os de token AC Defesa, que pediriam PIN) e assina um desafio.
// Só roda com ASSINADOR_WINSTORE_TEST=1.
func TestStoreOpenAndSign(t *testing.T) {
	if os.Getenv("ASSINADOR_WINSTORE_TEST") == "" {
		t.Skip("defina ASSINADOR_WINSTORE_TEST=1")
	}
	my, err := openMy()
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertCloseStore(my, 0)
	p := New(nil)
	tested := 0
	var prev *windows.CertContext
	for {
		c, err := windows.CertEnumCertificatesInStore(my, prev)
		if err != nil || c == nil {
			break
		}
		prev = c
		cert, err := parse(c)
		if err != nil || cert.IsCA || !hasPrivateKey(c) || strings.Contains(cert.Issuer.CommonName, "Defesa") {
			continue
		}
		thumb := sha1.Sum(cert.Raw)
		sess, err := p.Open(context.Background(), keys.KeySource{Type: keys.ProviderWindows, ID: hex.EncodeToString(thumb[:])}, nil)
		if err != nil {
			t.Errorf("%s: abrir: %v", cert.Subject.CommonName, err)
			continue
		}
		s := sess.(*session)
		signer, _ := sess.Signer()
		err = keys.VerifyPrivateKeyPossession(sess.Certificate(), signer)
		kind := "CryptoAPI"
		if s.keySpec == windows.CERT_NCRYPT_KEY_SPEC {
			kind = "CNG"
		}
		t.Logf("%s | %s | cadeia=%d | assinatura: %v", cert.Subject.CommonName, kind, len(sess.Chain()), err)
		if err != nil {
			t.Errorf("%s: assinatura não confere: %v", cert.Subject.CommonName, err)
		}
		_ = sess.Close()
		tested++
	}
	if tested == 0 {
		t.Skip("nenhum certificado de teste com chave no repositório")
	}
}
