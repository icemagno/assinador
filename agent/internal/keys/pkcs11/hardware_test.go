package pkcs11

import (
	"context"
	"os"
	"testing"
)

// TestHardwareDiscover lista os tokens conectados de verdade (sem PIN).
// Só roda com ASSINADOR_TOKEN_TEST=1.
func TestHardwareDiscover(t *testing.T) {
	if os.Getenv("ASSINADOR_TOKEN_TEST") == "" {
		t.Skip("defina ASSINADOR_TOKEN_TEST=1 com um token conectado")
	}
	p := New(DefaultLibraries())
	if !p.Available() {
		t.Fatal("nenhuma biblioteca PKCS#11 instalada")
	}
	for i := 0; i < 2; i++ {
		srcs, err := p.Discover(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range srcs {
			t.Logf("id=%s slot=%d lib=%s label=%q aviso=%q", s.ID, s.SlotID, s.Library, s.Label, p.PINWarning(s))
		}
		if len(srcs) == 0 {
			t.Fatal("nenhum token encontrado")
		}
	}
}
