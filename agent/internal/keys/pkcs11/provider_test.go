package pkcs11

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"assinador/agent/internal/keys"
)

// fakeToken simula uma biblioteca PKCS#11 com um token: AC + certificado do titular + chave.
type fakeToken struct {
	pin       string
	present   bool
	flags     uint32
	key       *rsa.PrivateKey
	userDER   []byte
	caDER     []byte
	loggedIn  bool
	sessions  map[uint32]bool
	next      uint32
	signMech  uint32
	finalized bool // simula a biblioteca reiniciada por outro componente
}

const (
	objCA   = 10
	objUser = 11
	objKey  = 12
)

func newFakeToken(t *testing.T) *fakeToken {
	t.Helper()
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AC Teste"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	userKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	user := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "FULANO DE TAL:12345678901"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	userDER, _ := x509.CreateCertificate(rand.Reader, user, caCert, &userKey.PublicKey, caKey)
	return &fakeToken{pin: "1234", present: true, flags: ckfTokenInitialized | ckfLoginRequired,
		key: userKey, userDER: userDER, caDER: caDER, sessions: map[uint32]bool{}}
}

func (f *fakeToken) Initialize() error { f.finalized = false; return nil }
func (f *fakeToken) Finalize() error   { f.finalized = true; return nil }
func (f *fakeToken) Slots(bool) ([]uint32, error) {
	if f.finalized {
		return nil, ckError(ckrCryptokiNotInitialized)
	}
	if !f.present {
		return nil, nil
	}
	return []uint32{7}, nil
}
func (f *fakeToken) TokenInfo(slot uint32) (tokenInfo, error) {
	if f.finalized {
		return tokenInfo{}, ckError(ckrCryptokiNotInitialized)
	}
	if !f.present || slot != 7 {
		return tokenInfo{}, ckError(ckrTokenNotPresent)
	}
	return tokenInfo{Label: "TOKEN", Manufacturer: "Fab", Model: "M", Serial: "S1", Flags: f.flags}, nil
}
func (f *fakeToken) OpenSession(uint32) (uint32, error) {
	f.next++
	f.sessions[f.next] = true
	return f.next, nil
}
func (f *fakeToken) CloseSession(h uint32) error { delete(f.sessions, h); return nil }
func (f *fakeToken) Login(_ uint32, pin []byte) error {
	if f.loggedIn {
		return ckError(ckrUserAlreadyLoggedIn)
	}
	if string(pin) != f.pin {
		return ckError(ckrPINIncorrect)
	}
	f.loggedIn = true
	return nil
}
func (f *fakeToken) Logout(uint32) error { f.loggedIn = false; return nil }
func (f *fakeToken) FindObjects(_ uint32, class uint32) ([]uint32, error) {
	switch class {
	case ckoCertificate:
		return []uint32{objCA, objUser}, nil
	case ckoPrivateKey:
		if f.loggedIn {
			return []uint32{objKey}, nil
		}
	}
	return nil, nil
}
func (f *fakeToken) Attribute(_, obj, attr uint32) ([]byte, error) {
	switch {
	case obj == objCA && attr == ckaValue:
		return f.caDER, nil
	case obj == objUser && attr == ckaValue:
		return f.userDER, nil
	case attr == ckaID && obj == objCA:
		return []byte{0xCA}, nil
	case attr == ckaID:
		return []byte{0x01}, nil
	}
	return nil, ckError(0x12)
}
func (f *fakeToken) Sign(_, key, mech uint32, data []byte) ([]byte, error) {
	if !f.present {
		return nil, ckError(ckrDeviceRemoved)
	}
	f.signMech = mech
	// CKM_RSA_PKCS: data já é o DigestInfo; crypto.Hash(0) assina o bloco como veio.
	return rsa.SignPKCS1v15(rand.Reader, f.key, crypto.Hash(0), data)
}

func newTestProvider(f *fakeToken) *Provider {
	openLibrary = func(string) (cryptoki, error) { return f, nil }
	p := New([]string{"fake.dll"})
	p.exists = func(string) bool { return true }
	return p
}

func TestTokenDiscoverOpenSign(t *testing.T) {
	f := newFakeToken(t)
	p := newTestProvider(f)
	defer func() { openLibrary = openNative }()

	srcs, err := p.Discover(context.Background())
	if err != nil || len(srcs) != 1 {
		t.Fatalf("discover: %v %v", srcs, err)
	}
	src := srcs[0]
	if src.Label != "Token USB: FULANO DE TAL (Fab)" || src.ID == "" {
		t.Fatalf("label/id inesperados: %+v", src)
	}

	if _, err := p.Open(context.Background(), src, []byte("0000")); !errors.Is(err, keys.ErrInvalidPIN) {
		t.Fatalf("PIN errado deveria dar ErrInvalidPIN: %v", err)
	}
	if len(f.sessions) != 0 {
		t.Fatal("sessão vazou após PIN errado")
	}

	sess, err := p.Open(context.Background(), src, []byte("1234"))
	if err != nil {
		t.Fatal(err)
	}
	if sess.Certificate().Subject.CommonName != "FULANO DE TAL:12345678901" || len(sess.Chain()) != 1 {
		t.Fatalf("certificado/cadeia errados: %v %d", sess.Certificate().Subject, len(sess.Chain()))
	}
	signer, err := sess.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.VerifyPrivateKeyPossession(sess.Certificate(), signer); err != nil {
		t.Fatalf("assinatura do token não confere: %v", err)
	}
	if f.signMech != ckmRSAPKCS {
		t.Fatalf("mecanismo esperado CKM_RSA_PKCS, veio 0x%X", f.signMech)
	}

	f.present = false
	d := sha256.Sum256([]byte("x"))
	if _, err := signer.Sign(rand.Reader, d[:], crypto.SHA256); !errors.Is(err, keys.ErrTokenRemoved) {
		t.Fatalf("token removido deveria dar ErrTokenRemoved: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	if f.loggedIn || len(f.sessions) != 0 {
		t.Fatal("Close deveria fazer logout e fechar a sessão")
	}
	if _, err := sess.Signer(); !errors.Is(err, keys.ErrSessionClosed) {
		t.Fatal("sessão fechada não deveria assinar")
	}
	if _, err := p.Open(context.Background(), src, []byte("1234")); !errors.Is(err, keys.ErrTokenRemoved) {
		t.Fatalf("abrir sem token deveria dar ErrTokenRemoved: %v", err)
	}
}

func TestTokenPINWarningsAndLock(t *testing.T) {
	f := newFakeToken(t)
	p := newTestProvider(f)
	defer func() { openLibrary = openNative }()
	srcs, _ := p.Discover(context.Background())
	src := srcs[0]

	f.flags |= ckfUserPINFinalTry
	if w := p.PINWarning(src); w == "" {
		t.Fatal("esperava aviso de última tentativa")
	}
	f.flags |= ckfUserPINLocked
	if _, err := p.Open(context.Background(), src, []byte("1234")); !errors.Is(err, keys.ErrPINLocked) {
		t.Fatalf("token bloqueado deveria dar ErrPINLocked: %v", err)
	}
}

func TestTokenOpenRecoversFromExternalFinalize(t *testing.T) {
	f := newFakeToken(t)
	p := newTestProvider(f)
	defer func() { openLibrary = openNative }()
	srcs, _ := p.Discover(context.Background())
	f.finalized = true // outro componente do fabricante chamou C_Finalize
	sess, err := p.Open(context.Background(), srcs[0], []byte("1234"))
	if err != nil {
		t.Fatalf("deveria reinicializar e abrir: %v", err)
	}
	_ = sess.Close()
}
