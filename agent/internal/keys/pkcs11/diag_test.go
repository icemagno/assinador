package pkcs11

import (
	"context"
	"os"
	"testing"
)

// TestHardwarePreLogin repete, sem PIN, os passos de Open anteriores ao C_Login.
func TestHardwarePreLogin(t *testing.T) {
	if os.Getenv("ASSINADOR_TOKEN_TEST") == "" {
		t.Skip("defina ASSINADOR_TOKEN_TEST=1")
	}
	p := New(DefaultLibraries())
	srcs, err := p.Discover(context.Background())
	if err != nil || len(srcs) == 0 {
		t.Fatalf("discover: %v %v", srcs, err)
	}
	src := srcs[0]
	lib, _ := p.load(src.Library)
	info, err := lib.ck.TokenInfo(uint32(src.SlotID))
	t.Logf("src.Serial=%q info=%+v err=%v", src.Serial, info, err)
	slot, info2, err := findSlot(lib.ck, src)
	t.Logf("findSlot: slot=%d flags=0x%X err=%v", slot, info2.Flags, err)
	if err != nil {
		t.Fatal(err)
	}
	h, err := lib.ck.OpenSession(slot)
	t.Logf("OpenSession: h=%d err=%v", h, err)
	if err == nil {
		objs, ferr := lib.ck.FindObjects(h, ckoCertificate)
		t.Logf("certificados públicos: %d err=%v", len(objs), ferr)
		t.Logf("CloseSession: %v", lib.ck.CloseSession(h))
	}
}
