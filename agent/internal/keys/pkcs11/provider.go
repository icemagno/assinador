// Package pkcs11 implementa o provedor de chave para token USB / smartcard (PKCS#11).
// O token entrega uma keys.KeySession como o arquivo PKCS#12: daí em diante o login,
// a sessão de 60 s e a assinatura seguem o mesmo caminho para os dois.
package pkcs11

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"assinador/agent/internal/keys"
)

// DefaultLibraries lista as bibliotecas PKCS#11 conhecidas, na ordem de preferência.
// Um mesmo token visto por duas bibliotecas aparece uma vez só (a primeira vence),
// por isso o OpenSC, genérico, fica por último.
func DefaultLibraries() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	pf := os.Getenv("ProgramFiles")
	return []string{
		filepath.Join(sys, "aetpkss1.dll"),      // SafeSign IC — G&D StarSign (AC Defesa)
		filepath.Join(sys, "eTPKCS11.dll"),      // SafeNet / Thales eToken
		filepath.Join(sys, "IDPrimePKCS11.dll"), // Thales / Gemalto IDPrime
		filepath.Join(sys, "WDPKCS.dll"),        // Watchdata
		filepath.Join(sys, "eps2003csp11.dll"),  // Feitian ePass2003
		filepath.Join(sys, "asepkcs.dll"),       // Athena
		filepath.Join(pf, "OpenSC Project", "OpenSC", "pkcs11", "opensc-pkcs11.dll"),
	}
}

// reinitInterval limita a reinicialização da biblioteca usada para enxergar leitoras
// conectadas depois do carregamento.
const reinitInterval = 5 * time.Second

type Provider struct {
	candidates []string
	exists     func(path string) bool
	now        func() time.Time

	mu    sync.Mutex
	libs  map[string]*library
	cache map[string]cachedToken // chave: biblioteca|fabricante|série
}

type library struct {
	path string
	ck   cryptoki

	mu           sync.Mutex // serializa todas as chamadas à biblioteca
	openSessions int
	lastReinit   time.Time
}

type cachedToken struct {
	holder string
}

func New(libraries []string) *Provider {
	return &Provider{
		candidates: dedupe(libraries),
		exists: func(p string) bool {
			st, err := os.Stat(p)
			return err == nil && !st.IsDir()
		},
		now:   time.Now,
		libs:  make(map[string]*library),
		cache: make(map[string]cachedToken),
	}
}

func (p *Provider) Type() keys.ProviderType { return keys.ProviderPKCS11 }
func (p *Provider) DisplayName() string     { return "Token USB / Smartcard (PKCS#11)" }

// Available informa se há ao menos uma biblioteca de fabricante instalada.
func (p *Provider) Available() bool { return len(p.installed()) > 0 }

func (p *Provider) installed() []string {
	var out []string
	for _, c := range p.candidates {
		if p.exists(c) {
			out = append(out, c)
		}
	}
	return out
}

func (p *Provider) load(path string) (*library, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lib, ok := p.libs[path]; ok {
		return lib, nil
	}
	ck, err := openLibrary(path)
	if err != nil {
		return nil, err
	}
	if err := ck.Initialize(); err != nil {
		return nil, fmt.Errorf("falha ao inicializar %s: %w", filepath.Base(path), err)
	}
	lib := &library{path: path, ck: ck, lastReinit: p.now()}
	p.libs[path] = lib
	return lib, nil
}

// Discover lista os tokens conectados agora. É barato o bastante para ser chamado
// periodicamente (detecção de inserção/remoção). Não pede PIN.
func (p *Provider) Discover(_ context.Context) ([]keys.KeySource, error) {
	var out []keys.KeySource
	seen := map[string]bool{}
	var firstErr error
	for _, path := range p.installed() {
		lib, err := p.load(path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		srcs, err := p.scan(lib)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for _, s := range srcs {
			serial := s.Serial[strings.LastIndex(s.Serial, "|")+1:]
			if seen[serial] {
				continue
			}
			seen[serial] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (p *Provider) scan(lib *library) ([]keys.KeySource, error) {
	lib.mu.Lock()
	defer lib.mu.Unlock()

	slots, err := lib.ck.Slots(true)
	if isCK(err, ckrCryptokiNotInitialized) {
		if err = lib.ck.Initialize(); err == nil {
			slots, err = lib.ck.Slots(true)
		}
	}
	if err != nil {
		return nil, err
	}
	// Algumas bibliotecas só enxergam leitoras conectadas depois de C_Initialize.
	if len(slots) == 0 && lib.openSessions == 0 && p.now().Sub(lib.lastReinit) >= reinitInterval {
		lib.lastReinit = p.now()
		_ = lib.ck.Finalize()
		if err := lib.ck.Initialize(); err != nil {
			return nil, err
		}
		if slots, err = lib.ck.Slots(true); err != nil {
			return nil, err
		}
	}

	var out []keys.KeySource
	for _, slot := range slots {
		info, err := lib.ck.TokenInfo(slot)
		if err != nil || info.Flags&ckfTokenInitialized == 0 {
			continue
		}
		identity := info.Manufacturer + "|" + info.Serial
		cacheKey := lib.path + "|" + identity

		p.mu.Lock()
		ct, ok := p.cache[cacheKey]
		p.mu.Unlock()
		if !ok {
			ct = cachedToken{holder: p.readHolder(lib, slot)}
			p.mu.Lock()
			p.cache[cacheKey] = ct
			p.mu.Unlock()
		}

		name := ct.holder
		if name == "" {
			name = info.Label
		}
		sum := sha256.Sum256([]byte(identity))
		out = append(out, keys.KeySource{
			Type:    keys.ProviderPKCS11,
			ID:      hex.EncodeToString(sum[:8]),
			Library: lib.path,
			SlotID:  uint(slot),
			Serial:  identity,
			Label:   fmt.Sprintf("Token USB: %s (%s)", name, info.Manufacturer),
		})
	}
	return out, nil
}

// readHolder lê, sem login, o nome do titular no certificado público do token.
func (p *Provider) readHolder(lib *library, slot uint32) string {
	h, err := lib.ck.OpenSession(slot)
	if err != nil {
		return ""
	}
	defer lib.ck.CloseSession(h)
	certs := readCertificates(lib.ck, h)
	user, _ := pickUser(certs, nil)
	if user == nil {
		return ""
	}
	return keys.ExtractIdentity(user.cert).FullName
}

// PINWarning devolve um aviso para a janela do PIN quando o token está perto de bloquear.
func (p *Provider) PINWarning(src keys.KeySource) string {
	lib, err := p.load(src.Library)
	if err != nil {
		return ""
	}
	lib.mu.Lock()
	defer lib.mu.Unlock()
	_, info, err := findSlot(lib.ck, src)
	if err != nil {
		return ""
	}
	switch {
	case info.Flags&ckfUserPINFinalTry != 0:
		return "ATENÇÃO: ÚLTIMA TENTATIVA. Um PIN errado agora BLOQUEIA o token."
	case info.Flags&ckfUserPINCountLow != 0:
		return "Atenção: já houve PIN incorreto; restam poucas tentativas antes do bloqueio do token."
	}
	return ""
}

// Open faz o login no token com o PIN e localiza o certificado do titular e a chave privada.
func (p *Provider) Open(_ context.Context, src keys.KeySource, pin []byte) (keys.KeySession, error) {
	if src.Library == "" {
		return nil, keys.ErrTokenRemoved
	}
	lib, err := p.load(src.Library)
	if err != nil {
		return nil, err
	}
	lib.mu.Lock()
	defer lib.mu.Unlock()

	sess, err := p.openOnce(lib, src, pin)
	if err != nil && needsReinit(err) && lib.openSessions == 0 {
		// A biblioteca perdeu o estado (ex.: reiniciada por outro componente do fabricante no
		// mesmo processo, como o CSP usado pelo certificado do Windows). Esses erros ocorrem
		// antes de o PIN ser conferido, então tentar de novo não gasta tentativa.
		_ = lib.ck.Finalize()
		if ierr := lib.ck.Initialize(); ierr == nil {
			lib.lastReinit = p.now()
			sess, err = p.openOnce(lib, src, pin)
		}
	}
	return sess, err
}

func (p *Provider) openOnce(lib *library, src keys.KeySource, pin []byte) (keys.KeySession, error) {
	slot, info, err := findSlot(lib.ck, src)
	if err != nil {
		return nil, err
	}
	if info.Flags&ckfUserPINLocked != 0 {
		return nil, keys.ErrPINLocked
	}

	h, err := lib.ck.OpenSession(slot)
	if err != nil {
		return nil, stageErr("C_OpenSession", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = lib.ck.CloseSession(h)
		}
	}()

	if info.Flags&ckfProtectedAuthPath != 0 && len(pin) == 0 {
		pin = nil
	}
	if err := lib.ck.Login(h, pin); err != nil && !isCK(err, ckrUserAlreadyLoggedIn) {
		return nil, stageErr("C_Login", err)
	}

	certs := readCertificates(lib.ck, h)
	keyObjs, err := lib.ck.FindObjects(h, ckoPrivateKey)
	if err != nil {
		_ = lib.ck.Logout(h)
		return nil, stageErr("C_FindObjects", err)
	}
	keyIDs := make(map[string]uint32, len(keyObjs))
	for _, k := range keyObjs {
		id, _ := lib.ck.Attribute(h, k, ckaID)
		keyIDs[string(id)] = k
	}
	user, chain := pickUser(certs, keyIDs)
	if user == nil {
		_ = lib.ck.Logout(h)
		return nil, keys.ErrNoTokenKey
	}
	key, found := keyIDs[string(user.id)]
	if !found && len(keyObjs) == 1 {
		key, found = keyObjs[0], true
	}
	if !found {
		_ = lib.ck.Logout(h)
		return nil, keys.ErrNoTokenKey
	}

	ok = true
	lib.openSessions++
	return &session{lib: lib, handle: h, key: key, cert: user.cert, chain: chain}, nil
}

// needsReinit: erros de estado da biblioteca/sessão, anteriores à conferência do PIN.
func needsReinit(err error) bool {
	return isCK(err, ckrCryptokiNotInitialized, ckrSessionHandleInvalid, ckrSessionClosed)
}

// tokenErr guarda o erro traduzido (para a regra de negócio) e o código PKCS#11 original
// com o passo que falhou (para o diagnóstico).
type tokenErr struct {
	stage  string
	raw    error
	mapped error
}

func (e *tokenErr) Error() string {
	if errors.Is(e.mapped, keys.ErrInvalidPIN) || errors.Is(e.mapped, keys.ErrPINLocked) {
		return e.mapped.Error()
	}
	if e.mapped == e.raw {
		return fmt.Sprintf("%s: %v", e.stage, e.raw)
	}
	return fmt.Sprintf("%v [%s: %v]", e.mapped, e.stage, e.raw)
}

func (e *tokenErr) Unwrap() []error { return []error{e.mapped, e.raw} }

func stageErr(stage string, err error) error {
	if err == nil {
		return nil
	}
	return &tokenErr{stage: stage, raw: err, mapped: mapErr(err)}
}

func findSlot(ck cryptoki, src keys.KeySource) (uint32, tokenInfo, error) {
	matches := func(info tokenInfo) bool {
		return src.Serial == "" || info.Manufacturer+"|"+info.Serial == src.Serial
	}
	info, lastErr := ck.TokenInfo(uint32(src.SlotID))
	if lastErr == nil && matches(info) {
		return uint32(src.SlotID), info, nil
	}
	slots, err := ck.Slots(true)
	if err != nil {
		return 0, tokenInfo{}, stageErr("C_GetSlotList", err)
	}
	for _, s := range slots {
		if info, err := ck.TokenInfo(s); err == nil && matches(info) {
			return s, info, nil
		} else if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return 0, tokenInfo{}, &tokenErr{stage: "C_GetTokenInfo", raw: lastErr, mapped: keys.ErrTokenRemoved}
	}
	return 0, tokenInfo{}, keys.ErrTokenRemoved
}

type tokenCert struct {
	cert *x509.Certificate
	id   []byte
}

func readCertificates(ck cryptoki, h uint32) []tokenCert {
	objs, err := ck.FindObjects(h, ckoCertificate)
	if err != nil {
		return nil
	}
	var out []tokenCert
	for _, o := range objs {
		der, err := ck.Attribute(h, o, ckaValue)
		if err != nil {
			continue
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		id, _ := ck.Attribute(h, o, ckaID)
		out = append(out, tokenCert{cert: c, id: id})
	}
	return out
}

// pickUser escolhe o certificado do titular (não-AC; com chave privada correspondente,
// quando keyIDs é informado; o mais recente) e monta a cadeia com os demais.
func pickUser(certs []tokenCert, keyIDs map[string]uint32) (*tokenCert, []*x509.Certificate) {
	var candidates []tokenCert
	for _, c := range certs {
		if c.cert.IsCA {
			continue
		}
		if keyIDs != nil {
			if _, ok := keyIDs[string(c.id)]; !ok && len(keyIDs) != 1 {
				continue
			}
		}
		candidates = append(candidates, c)
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].cert.NotAfter.After(candidates[j].cert.NotAfter)
	})
	user := candidates[0]

	var chain []*x509.Certificate
	cur := user.cert
	for len(chain) < 8 && !bytes.Equal(cur.RawSubject, cur.RawIssuer) {
		var next *x509.Certificate
		for _, c := range certs {
			if bytes.Equal(c.cert.RawSubject, cur.RawIssuer) && !bytes.Equal(c.cert.Raw, user.cert.Raw) && !containsCert(chain, c.cert) {
				next = c.cert
				break
			}
		}
		if next == nil {
			break
		}
		chain = append(chain, next)
		cur = next
	}
	return &user, chain
}

func containsCert(list []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range list {
		if bytes.Equal(x.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case isCK(err, ckrPINIncorrect, ckrPINInvalid, ckrPINLenRange):
		return keys.ErrInvalidPIN
	case isCK(err, ckrPINLocked):
		return keys.ErrPINLocked
	case isCK(err, ckrPINExpired):
		return fmt.Errorf("o PIN do token expirou; troque-o no programa do fabricante: %w", err)
	case isCK(err, ckrTokenNotPresent, ckrDeviceRemoved, ckrSessionHandleInvalid, ckrSessionClosed, ckrTokenNotRecognized):
		return keys.ErrTokenRemoved
	case isCK(err, ckrFunctionCanceled):
		return keys.ErrDialogCanceled
	}
	return err
}

// session é o token aberto (logado). Implementa keys.KeySession.
type session struct {
	lib    *library
	handle uint32
	key    uint32
	cert   *x509.Certificate
	chain  []*x509.Certificate
	closed bool
}

func (s *session) Certificate() *x509.Certificate { return s.cert }
func (s *session) Chain() []*x509.Certificate     { return s.chain }

func (s *session) Signer() (crypto.Signer, error) {
	s.lib.mu.Lock()
	defer s.lib.mu.Unlock()
	if s.closed {
		return nil, keys.ErrSessionClosed
	}
	return &signer{s: s}, nil
}

func (s *session) Close() error {
	s.lib.mu.Lock()
	defer s.lib.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.lib.openSessions--
	_ = s.lib.ck.Logout(s.handle)
	return mapErr(s.lib.ck.CloseSession(s.handle))
}

type signer struct{ s *session }

func (k *signer) Public() crypto.PublicKey { return k.s.cert.PublicKey }

var digestInfoPrefix = map[crypto.Hash][]byte{
	crypto.SHA1:   {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14},
	crypto.SHA224: {0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c},
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

// Sign assina o digest dentro do token (a chave privada nunca sai dele).
func (k *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errors.New("token: assinatura RSA-PSS não suportada")
	}
	var mech uint32
	var data []byte
	switch k.s.cert.PublicKey.(type) {
	case *rsa.PublicKey:
		prefix, ok := digestInfoPrefix[opts.HashFunc()]
		if !ok || len(digest) != opts.HashFunc().Size() {
			return nil, fmt.Errorf("token: hash %v não suportado", opts.HashFunc())
		}
		mech, data = ckmRSAPKCS, append(append([]byte{}, prefix...), digest...)
	case *ecdsa.PublicKey:
		mech, data = ckmECDSA, digest
	default:
		return nil, keys.ErrUnsupportedKeyType
	}

	k.s.lib.mu.Lock()
	if k.s.closed {
		k.s.lib.mu.Unlock()
		return nil, keys.ErrSessionClosed
	}
	sig, err := k.s.lib.ck.Sign(k.s.handle, k.s.key, mech, data)
	k.s.lib.mu.Unlock()
	if err != nil {
		return nil, mapErr(err)
	}
	if mech == ckmECDSA {
		return ecdsaRawToASN1(sig)
	}
	return sig, nil
}

func ecdsaRawToASN1(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, errors.New("token: assinatura ECDSA com tamanho inválido")
	}
	half := len(raw) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(raw[:half]),
		new(big.Int).SetBytes(raw[half:]),
	})
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		k := strings.ToLower(s)
		if s == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}
