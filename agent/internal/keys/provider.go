package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ProviderType identifica o tipo de provedor de chave criptográfica.
type ProviderType string

const (
	ProviderPKCS12  ProviderType = "pkcs12"
	ProviderPKCS11  ProviderType = "pkcs11"  // token USB / smartcard
	ProviderWindows ProviderType = "windows" // certificado instalado no Windows (o do navegador)
)

var (
	ErrNotImplemented     = errors.New("provedor ainda não implementado nesta versão")
	ErrProviderNotFound   = errors.New("provedor de chave não encontrado")
	ErrInvalidPIN         = errors.New("PIN/senha incorreto")
	ErrInvalidKeystore    = errors.New("arquivo de keystore inválido ou corrompido")
	ErrKeyMismatch        = errors.New("a chave privada não corresponde ao certificado")
	ErrSessionClosed      = errors.New("sessão de chave fechada")
	ErrDialogCanceled     = errors.New("operação cancelada pelo usuário")
	ErrUnsupportedKeyType = errors.New("tipo de chave pública não suportado")
	ErrCertificateExpired = errors.New("certificado fora do período de validade")
	ErrMissingDigitalSign = errors.New("certificado não possui uso digitalSignature")
	ErrPINLocked          = errors.New("PIN do token BLOQUEADO por excesso de tentativas; desbloqueie-o com o PUK no programa do fabricante")
	ErrTokenRemoved       = errors.New("token não encontrado: verifique se ele está conectado")
	ErrNoTokenKey         = errors.New("o token não tem certificado com chave privada utilizável para assinatura")
)

// KeySource identifica de onde vem a chave (arquivo .p12, slot de token USB, etc.).
type KeySource struct {
	Type    ProviderType `json:"type"`
	ID      string       `json:"id,omitempty"` // token: identificador estável (hash de fabricante+série)
	Path    string       `json:"-"`            // não exposto diretamente para a UI
	Library string       `json:"-"`            // PKCS#11: caminho da biblioteca do fabricante (.dll/.so)
	SlotID  uint         `json:"slotId,omitempty"`
	Serial  string       `json:"-"` // PKCS#11: fabricante|número de série do token
	Label   string       `json:"label"`
}

// PinPrompt desacopla a obtenção do PIN (implementação padrão: janela nativa do agente).
type PinPrompt func(ctx context.Context, src KeySource, reason string) ([]byte, error)

// KeyProvider abstrai a origem do certificado digital (PKCS#12 hoje, PKCS#11/Token USB no futuro).
type KeyProvider interface {
	Type() ProviderType
	DisplayName() string
	Available() bool
	Discover(ctx context.Context) ([]KeySource, error)
	Open(ctx context.Context, src KeySource, pin []byte) (KeySession, error)
}

// KeySession representa o keystore ou token aberto em memória.
// A chave privada nunca é exposta como bytes — apenas via crypto.Signer, garantindo
// total compatibilidade futura com tokens USB (PKCS#11).
type KeySession interface {
	Certificate() *x509.Certificate
	Chain() []*x509.Certificate
	Signer() (crypto.Signer, error)
	Close() error
}

// PINWarner é implementado por provedores que sabem avisar que o PIN está perto de
// bloquear (tokens). O aviso é mostrado na janela do PIN.
type PINWarner interface {
	PINWarning(src KeySource) string
}

// PINManager é implementado por provedores em que o PIN, quando existe, é pedido por
// outra janela (Windows/fabricante). Nesses casos o agente não abre a sua janela de PIN.
type PINManager interface {
	ManagesPIN() bool
}

// ProviderInfo descreve o estado de um provedor para a interface web.
type ProviderInfo struct {
	Type        ProviderType `json:"type"`
	DisplayName string       `json:"displayName"`
	Available   bool         `json:"available"`
}

// Registry gerencia os provedores de chave registrados no agente.
type Registry struct {
	mu        sync.RWMutex
	order     []ProviderType
	providers map[ProviderType]KeyProvider
}

func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[ProviderType]KeyProvider),
	}
}

func (r *Registry) Register(p KeyProvider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := p.Type()
	if _, exists := r.providers[t]; !exists {
		r.order = append(r.order, t)
	}
	r.providers[t] = p
}

func (r *Registry) Get(t ProviderType) (KeyProvider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[t]
	if !ok {
		return nil, ErrProviderNotFound
	}
	return p, nil
}

func (r *Registry) List() []ProviderInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ProviderInfo, 0, len(r.order))
	for _, t := range r.order {
		p := r.providers[t]
		out = append(out, ProviderInfo{
			Type:        p.Type(),
			DisplayName: p.DisplayName(),
			Available:   p.Available(),
		})
	}
	return out
}

// Identity contém os metadados públicos extraídos do certificado X.509 do usuário.
type Identity struct {
	FullName          string    `json:"fullName"`
	CommonName        string    `json:"commonName"`
	MaskedCPF         string    `json:"maskedCpf,omitempty"`
	IssuerCN          string    `json:"issuerCn"`
	SerialNumber      string    `json:"serialNumber"`
	FingerprintSHA256 string    `json:"fingerprintSha256"`
	NotBefore         time.Time `json:"notBefore"`
	NotAfter          time.Time `json:"notAfter"`
}

var (
	oidExtensionSAN    = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidICPBrasilPFInfo = asn1.ObjectIdentifier{2, 16, 76, 1, 3, 1}
)

// ExtractIdentity extrai nome completo, CPF (quando presente em formato ICP-Brasil)
// e metadados públicos de um certificado X.509.
func ExtractIdentity(cert *x509.Certificate) Identity {
	cn := strings.TrimSpace(cert.Subject.CommonName)
	fullName, cnCPF := splitICPBrasilCN(cn)

	cpf := extractICPBrasilCPF(cert)
	if cpf == "" {
		cpf = cnCPF
	}

	if fullName == "" {
		fullName = cn
	}
	if fullName == "" {
		fullName = cert.Subject.String()
	}

	sum := sha256.Sum256(cert.Raw)
	return Identity{
		FullName:          fullName,
		CommonName:        cn,
		MaskedCPF:         MaskCPF(cpf),
		IssuerCN:          strings.TrimSpace(cert.Issuer.CommonName),
		SerialNumber:      strings.ToUpper(cert.SerialNumber.Text(16)),
		FingerprintSHA256: FormatFingerprint(sum[:]),
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
	}
}

// splitICPBrasilCN trata os formatos comuns de CN na ICP-Brasil:
//   - "NOME COMPLETO:12345678901"
//   - "12345678901:NOME COMPLETO"
func splitICPBrasilCN(cn string) (name string, cpf string) {
	if idx := strings.LastIndex(cn, ":"); idx > 0 && idx < len(cn)-1 {
		suffix := strings.TrimSpace(cn[idx+1:])
		if isDigits(suffix) && len(suffix) == 11 {
			return strings.TrimSpace(cn[:idx]), suffix
		}
	}
	if idx := strings.Index(cn, ":"); idx > 0 && idx < len(cn)-1 {
		prefix := strings.TrimSpace(cn[:idx])
		if isDigits(prefix) && len(prefix) == 11 {
			return strings.TrimSpace(cn[idx+1:]), prefix
		}
	}
	return cn, ""
}

// extractICPBrasilCPF lê o OID 2.16.76.1.3.1 (Pessoa Física ICP-Brasil) em SubjectAltName.
// Estrutura do valor: DDMMAAAA (8) + CPF (11) + NIS (11) + RG (15) + UF/Org.
func extractICPBrasilCPF(cert *x509.Certificate) string {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidExtensionSAN) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			continue
		}
		rest := seq.Bytes
		for len(rest) > 0 {
			var elem asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &elem)
			if err != nil {
				break
			}
			// otherName tem tag context-specific 0 (constructed)
			if elem.Class != asn1.ClassContextSpecific || elem.Tag != 0 {
				continue
			}
			var oid asn1.ObjectIdentifier
			valRest, err := asn1.Unmarshal(elem.Bytes, &oid)
			if err != nil || !oid.Equal(oidICPBrasilPFInfo) {
				continue
			}
			var wrapper asn1.RawValue
			if _, err := asn1.Unmarshal(valRest, &wrapper); err != nil {
				continue
			}
			var inner asn1.RawValue
			if _, err := asn1.Unmarshal(wrapper.Bytes, &inner); err != nil {
				continue
			}
			raw := string(inner.Bytes)
			if len(raw) >= 19 {
				candidate := raw[8:19]
				if isDigits(candidate) {
					return candidate
				}
			}
		}
	}
	return ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// MaskCPF converte "12345678901" para "***.456.789-**".
func MaskCPF(cpf string) string {
	if len(cpf) != 11 || !isDigits(cpf) {
		return ""
	}
	return fmt.Sprintf("***.%s.%s-**", cpf[3:6], cpf[6:9])
}

// FormatFingerprint formata bytes SHA-256 em pares hexadecimais separados por ":".
func FormatFingerprint(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	parts := make([]string, 0, len(b))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// ShortFingerprint retorna uma versão curta (ex.: "AB:CD:EF:01…89:AB") para logs.
func ShortFingerprint(fp string) string {
	if len(fp) <= 17 {
		return fp
	}
	return fp[:11] + "…" + fp[len(fp)-5:]
}

// VerifyPrivateKeyPossession executa um desafio-resposta criptográfico local:
// gera um desafio aleatório de 32 bytes, assina com a chave privada e verifica
// a assinatura contra a chave pública do certificado X.509.
func VerifyPrivateKeyPossession(cert *x509.Certificate, signer crypto.Signer) error {
	if cert == nil || signer == nil {
		return ErrKeyMismatch
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return fmt.Errorf("falha ao gerar desafio aleatório: %w", err)
	}

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256(challenge)
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return fmt.Errorf("falha ao assinar desafio RSA: %w", err)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return ErrKeyMismatch
		}
		return nil

	case *ecdsa.PublicKey:
		digest := sha256.Sum256(challenge)
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return fmt.Errorf("falha ao assinar desafio ECDSA: %w", err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return ErrKeyMismatch
		}
		return nil

	case ed25519.PublicKey:
		sig, err := signer.Sign(rand.Reader, challenge, crypto.Hash(0))
		if err != nil {
			return fmt.Errorf("falha ao assinar desafio Ed25519: %w", err)
		}
		if !ed25519.Verify(pub, challenge, sig) {
			return ErrKeyMismatch
		}
		return nil

	default:
		return ErrUnsupportedKeyType
	}
}
