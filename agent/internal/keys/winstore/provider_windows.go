//go:build windows

// Package winstore implementa o provedor de chave "Certificado do Windows": usa os
// certificados pessoais instalados no Windows (o mesmo repositório que o navegador
// usa), seja chave em arquivo importado, token ou cartão. A assinatura é feita pelo
// próprio Windows (CNG ou CryptoAPI); o PIN, quando existe, é pedido pela janela do
// Windows/fabricante. Depois de aberto, segue o caminho comum aos demais provedores.
package winstore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"assinador/agent/internal/keys"
)

var (
	crypt32    = windows.NewLazySystemDLL("crypt32.dll")
	cryptui    = windows.NewLazySystemDLL("cryptui.dll")
	ncrypt     = windows.NewLazySystemDLL("ncrypt.dll")
	advapi32   = windows.NewLazySystemDLL("advapi32.dll")
	procProp   = crypt32.NewProc("CertGetCertificateContextProperty")
	procPick   = cryptui.NewProc("CryptUIDlgSelectCertificateFromStore")
	procNSign  = ncrypt.NewProc("NCryptSignHash")
	procNFree  = ncrypt.NewProc("NCryptFreeObject")
	procCHash  = advapi32.NewProc("CryptCreateHash")
	procSHash  = advapi32.NewProc("CryptSetHashParam")
	procSign   = advapi32.NewProc("CryptSignHashW")
	procDHash  = advapi32.NewProc("CryptDestroyHash")
	procRelCtx = advapi32.NewProc("CryptReleaseContext")
)

const (
	certKeyProvInfoPropID = 2
	encoding              = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
	bcryptPadPKCS1        = 0x2
	hpHashVal             = 0x2
)

// Foreground executa fn trazendo para frente as janelas nativas que ela abrir
// (seletor de certificado, PIN do fabricante). Injetado pelo pacote de diálogos.
type Foreground func(fn func())

type Provider struct {
	foreground Foreground
}

func New(fg Foreground) *Provider {
	if fg == nil {
		fg = func(fn func()) { fn() }
	}
	return &Provider{foreground: fg}
}

func (p *Provider) Type() keys.ProviderType { return keys.ProviderWindows }
func (p *Provider) DisplayName() string     { return "Certificado instalado no Windows" }
func (p *Provider) Available() bool         { return true }

// ManagesPIN: o PIN (quando a chave tem) é pedido pelo Windows/fabricante, não pelo agente.
func (p *Provider) ManagesPIN() bool { return true }

// Discover abre o seletor de certificados do Windows (o mesmo do navegador), com os
// certificados pessoais que têm chave privada.
func (p *Provider) Discover(ctx context.Context) ([]keys.KeySource, error) {
	my, err := openMy()
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(my, 0)

	mem, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("repositório temporário: %w", err)
	}
	defer windows.CertCloseStore(mem, 0)

	count := 0
	var prev *windows.CertContext
	for {
		c, err := windows.CertEnumCertificatesInStore(my, prev)
		if err != nil || c == nil {
			break
		}
		prev = c
		cert, perr := parse(c)
		if perr != nil || cert.IsCA || !hasPrivateKey(c) || !signingUsage(cert) {
			continue
		}
		if windows.CertAddCertificateContextToStore(mem, c, windows.CERT_STORE_ADD_ALWAYS, nil) == nil {
			count++
		}
	}
	if count == 0 {
		return nil, errors.New("nenhum certificado pessoal com chave privada instalado no Windows")
	}

	var chosen *windows.CertContext
	p.foreground(func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		title, _ := windows.UTF16PtrFromString("Assinador Digital — Escolha o certificado")
		text, _ := windows.UTF16PtrFromString("Escolha o certificado para entrar no Assinador Digital.")
		r, _, _ := procPick.Call(uintptr(mem), 0, uintptr(unsafe.Pointer(title)), uintptr(unsafe.Pointer(text)), 0, 0, 0)
		chosen = *(**windows.CertContext)(unsafe.Pointer(&r)) // ponteiro devolvido pela API nativa
	})
	if ctx.Err() != nil {
		if chosen != nil {
			windows.CertFreeCertificateContext(chosen)
		}
		return nil, ctx.Err()
	}
	if chosen == nil {
		return nil, keys.ErrDialogCanceled
	}
	defer windows.CertFreeCertificateContext(chosen)

	cert, err := parse(chosen)
	if err != nil {
		return nil, err
	}
	id := keys.ExtractIdentity(cert)
	thumb := sha1.Sum(cert.Raw)
	return []keys.KeySource{{
		Type:  keys.ProviderWindows,
		ID:    hex.EncodeToString(thumb[:]),
		Label: fmt.Sprintf("Windows: %s (%s)", id.FullName, id.IssuerCN),
	}}, nil
}

// Open localiza o certificado no repositório pessoal e obtém o acesso à chave privada.
// pin é ignorado: quem pede o PIN é o Windows/fabricante.
func (p *Provider) Open(_ context.Context, src keys.KeySource, _ []byte) (keys.KeySession, error) {
	thumb, err := hex.DecodeString(src.ID)
	if err != nil || len(thumb) != sha1.Size {
		return nil, keys.ErrInvalidKeystore
	}
	my, err := openMy()
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(my, 0)

	blob := windows.CryptHashBlob{Size: uint32(len(thumb)), Data: &thumb[0]}
	c, err := windows.CertFindCertificateInStore(my, encoding, 0, windows.CERT_FIND_HASH, unsafe.Pointer(&blob), nil)
	if err != nil || c == nil {
		return nil, errors.New("o certificado escolhido não está mais instalado no Windows (ou o token foi removido)")
	}
	ctx := windows.CertDuplicateCertificateContext(c)
	windows.CertFreeCertificateContext(c)

	cert, err := parse(ctx)
	if err != nil {
		windows.CertFreeCertificateContext(ctx)
		return nil, err
	}

	var handle windows.Handle
	var keySpec uint32
	var mustFree bool
	var acqErr error
	p.foreground(func() {
		acqErr = windows.CryptAcquireCertificatePrivateKey(ctx,
			windows.CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG|windows.CRYPT_ACQUIRE_COMPARE_KEY_FLAG,
			nil, &handle, &keySpec, &mustFree)
	})
	if acqErr != nil {
		windows.CertFreeCertificateContext(ctx)
		return nil, mapErr(fmt.Errorf("acesso à chave privada: %w", acqErr))
	}

	return &session{
		p: p, ctx: ctx, cert: cert, chain: chainOf(ctx, cert),
		key: handle, keySpec: keySpec, mustFree: mustFree,
	}, nil
}

func openMy() (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString("MY")
	h, err := windows.CertOpenSystemStore(0, name)
	if err != nil {
		return 0, fmt.Errorf("não foi possível abrir os certificados pessoais do Windows: %w", err)
	}
	return h, nil
}

func parse(c *windows.CertContext) (*x509.Certificate, error) {
	der := unsafe.Slice(c.EncodedCert, c.Length)
	return x509.ParseCertificate(append([]byte(nil), der...))
}

func hasPrivateKey(c *windows.CertContext) bool {
	var size uint32
	r, _, _ := procProp.Call(uintptr(unsafe.Pointer(c)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&size)))
	return r != 0 && size > 0
}

func signingUsage(c *x509.Certificate) bool {
	if c.KeyUsage == 0 {
		return true
	}
	return c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) != 0
}

// chainOf monta a cadeia com o mecanismo do Windows (sem o certificado do titular).
func chainOf(ctx *windows.CertContext, leaf *x509.Certificate) []*x509.Certificate {
	para := windows.CertChainPara{Size: uint32(unsafe.Sizeof(windows.CertChainPara{}))}
	var chain *windows.CertChainContext
	if err := windows.CertGetCertificateChain(0, ctx, nil, 0, &para, 0, 0, &chain); err != nil || chain == nil {
		return nil
	}
	defer windows.CertFreeCertificateChain(chain)
	if chain.ChainCount == 0 {
		return nil
	}
	simple := unsafe.Slice(chain.Chains, chain.ChainCount)[0]
	var out []*x509.Certificate
	for _, el := range unsafe.Slice(simple.Elements, simple.NumElements) {
		c, err := parse(el.CertContext)
		if err != nil || c.Equal(leaf) {
			continue
		}
		out = append(out, c)
	}
	return out
}

type session struct {
	p        *Provider
	mu       sync.Mutex
	ctx      *windows.CertContext
	cert     *x509.Certificate
	chain    []*x509.Certificate
	key      windows.Handle
	keySpec  uint32
	mustFree bool
	closed   bool
}

func (s *session) Certificate() *x509.Certificate { return s.cert }
func (s *session) Chain() []*x509.Certificate     { return s.chain }

func (s *session) Signer() (crypto.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, keys.ErrSessionClosed
	}
	return &signer{s: s}, nil
}

func (s *session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.mustFree {
		if s.keySpec == windows.CERT_NCRYPT_KEY_SPEC {
			procNFree.Call(uintptr(s.key))
		} else {
			procRelCtx.Call(uintptr(s.key), 0)
		}
	}
	windows.CertFreeCertificateContext(s.ctx)
	return nil
}

type signer struct{ s *session }

func (k *signer) Public() crypto.PublicKey { return k.s.cert.PublicKey }

var cngAlg = map[crypto.Hash]string{
	crypto.SHA1: "SHA1", crypto.SHA256: "SHA256", crypto.SHA384: "SHA384", crypto.SHA512: "SHA512",
}

var capiAlg = map[crypto.Hash]uintptr{
	crypto.SHA1: 0x8004, crypto.SHA256: 0x800c, crypto.SHA384: 0x800d, crypto.SHA512: 0x800e,
}

func (k *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errors.New("certificado do Windows: RSA-PSS não suportado")
	}
	h := opts.HashFunc()
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("certificado do Windows: hash %v inválido", h)
	}
	s := k.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, keys.ErrSessionClosed
	}

	var sig []byte
	var err error
	s.p.foreground(func() { // o PIN do fabricante pode aparecer aqui
		if s.keySpec == windows.CERT_NCRYPT_KEY_SPEC {
			sig, err = cngSign(s.key, s.cert.PublicKey, h, digest)
		} else {
			sig, err = capiSign(s.key, s.keySpec, s.cert.PublicKey, h, digest)
		}
	})
	return sig, mapErr(err)
}

func cngSign(key windows.Handle, pub crypto.PublicKey, h crypto.Hash, digest []byte) ([]byte, error) {
	var padding unsafe.Pointer
	var flags uintptr
	switch pub.(type) {
	case *rsa.PublicKey:
		alg, ok := cngAlg[h]
		if !ok {
			return nil, fmt.Errorf("hash %v não suportado", h)
		}
		algPtr, _ := windows.UTF16PtrFromString(alg)
		info := &struct{ alg *uint16 }{algPtr} // BCRYPT_PKCS1_PADDING_INFO
		padding, flags = unsafe.Pointer(info), bcryptPadPKCS1
	case *ecdsa.PublicKey:
	default:
		return nil, keys.ErrUnsupportedKeyType
	}
	var size uint32
	if st, _, _ := procNSign.Call(uintptr(key), uintptr(padding), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		0, 0, uintptr(unsafe.Pointer(&size)), flags); st != 0 {
		return nil, windows.Errno(st)
	}
	sig := make([]byte, size)
	if st, _, _ := procNSign.Call(uintptr(key), uintptr(padding), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(size), uintptr(unsafe.Pointer(&size)), flags); st != 0 {
		return nil, windows.Errno(st)
	}
	runtime.KeepAlive(padding)
	sig = sig[:size]
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		return rawToASN1(sig)
	}
	return sig, nil
}

// capiSign: chaves de CSP antigos (CryptoAPI), comuns em token de fabricante.
func capiSign(prov windows.Handle, keySpec uint32, pub crypto.PublicKey, h crypto.Hash, digest []byte) ([]byte, error) {
	if _, ok := pub.(*rsa.PublicKey); !ok {
		return nil, keys.ErrUnsupportedKeyType
	}
	alg, ok := capiAlg[h]
	if !ok {
		return nil, fmt.Errorf("hash %v não suportado", h)
	}
	var hash uintptr
	if r, _, e := procCHash.Call(uintptr(prov), alg, 0, 0, uintptr(unsafe.Pointer(&hash))); r == 0 {
		return nil, fmt.Errorf("CryptCreateHash: %w", e)
	}
	defer procDHash.Call(hash)
	if r, _, e := procSHash.Call(hash, hpHashVal, uintptr(unsafe.Pointer(&digest[0])), 0); r == 0 {
		return nil, fmt.Errorf("CryptSetHashParam: %w", e)
	}
	var size uint32
	if r, _, e := procSign.Call(hash, uintptr(keySpec), 0, 0, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, e
	}
	sig := make([]byte, size)
	if r, _, e := procSign.Call(hash, uintptr(keySpec), 0, 0, uintptr(unsafe.Pointer(&sig[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, e
	}
	sig = sig[:size]
	for i, j := 0, len(sig)-1; i < j; i, j = i+1, j-1 { // CryptoAPI devolve little-endian
		sig[i], sig[j] = sig[j], sig[i]
	}
	return sig, nil
}

func rawToASN1(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, errors.New("assinatura ECDSA com tamanho inválido")
	}
	half := len(raw) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:half]), new(big.Int).SetBytes(raw[half:])})
}

// mapErr traduz os códigos de cancelamento e PIN do Windows/cartão.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var code uint32
	var errno windows.Errno
	if errors.As(err, &errno) {
		code = uint32(errno)
	}
	switch code {
	case 0x8010006E, 0x800704C7, 0x4C7, 0x80090036: // cancelado pelo usuário
		return keys.ErrDialogCanceled
	case 0x8010006B: // SCARD_W_WRONG_CHV
		return keys.ErrInvalidPIN
	case 0x8010006C: // SCARD_W_CHV_BLOCKED
		return keys.ErrPINLocked
	case 0x8010000C, 0x80100069, 0x80100066: // sem cartão / removido
		return keys.ErrTokenRemoved
	}
	if strings.Contains(err.Error(), "cancel") {
		return keys.ErrDialogCanceled
	}
	return err
}
