package pkcs12

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"assinador/agent/internal/keys"
)

const maxKeystoreBytes = 2 * 1024 * 1024 // 2 MB

// FilePickerFunc retorna o caminho de um arquivo .p12/.pfx selecionado pelo usuário.
type FilePickerFunc func(ctx context.Context) (string, error)

// Provider implementa keys.KeyProvider para arquivos PKCS#12 (.p12 / .pfx),
// suportando tanto codificação BER (OpenSSL, Bouncy Castle, Java, ICP-Brasil) quanto DER.
type Provider struct {
	pickFile FilePickerFunc
}

func New(pickFile FilePickerFunc) *Provider {
	return &Provider{pickFile: pickFile}
}

func (p *Provider) Type() keys.ProviderType {
	return keys.ProviderPKCS12
}

func (p *Provider) DisplayName() string {
	return "Certificado em arquivo (PKCS#12)"
}

func (p *Provider) Available() bool {
	return true
}

func (p *Provider) Discover(ctx context.Context) ([]keys.KeySource, error) {
	if p.pickFile == nil {
		return nil, errors.New("seletor de arquivos não configurado")
	}
	path, err := p.pickFile(ctx)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, keys.ErrDialogCanceled
	}
	return []keys.KeySource{
		{
			Type:  keys.ProviderPKCS12,
			Path:  path,
			Label: filepath.Base(path),
		},
	}, nil
}

// Open lê o arquivo PKCS#12 do disco, decodifica (BER ou DER) com o PIN fornecido,
// valida que a chave privada corresponde ao certificado via desafio-resposta local
// e limpa os buffers temporários da memória.
func (p *Provider) Open(_ context.Context, src keys.KeySource, pin []byte) (keys.KeySession, error) {
	if src.Path == "" {
		return nil, keys.ErrInvalidKeystore
	}

	info, err := os.Stat(src.Path)
	if err != nil {
		return nil, fmt.Errorf("não foi possível acessar o keystore: %w", err)
	}
	if info.IsDir() || info.Size() == 0 || info.Size() > maxKeystoreBytes {
		return nil, keys.ErrInvalidKeystore
	}

	pfxData, err := os.ReadFile(src.Path)
	if err != nil {
		return nil, fmt.Errorf("falha ao ler o arquivo do keystore: %w", err)
	}
	defer clear(pfxData)

	decoded, err := decodePKCS12(pfxData, string(pin))
	if err != nil {
		return nil, err
	}

	// Garante criptograficamente que a chave privada desbloqueada corresponde ao certificado.
	if err := keys.VerifyPrivateKeyPossession(decoded.cert, decoded.signer); err != nil {
		return nil, err
	}

	return &p12Session{
		cert:   decoded.cert,
		chain:  decoded.chain,
		signer: decoded.signer,
	}, nil
}

type p12Session struct {
	mu     sync.RWMutex
	closed bool
	cert   *x509.Certificate
	chain  []*x509.Certificate
	signer crypto.Signer
}

func (s *p12Session) Certificate() *x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert
}

func (s *p12Session) Chain() []*x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*x509.Certificate, len(s.chain))
	copy(out, s.chain)
	return out
}

func (s *p12Session) Signer() (crypto.Signer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.signer == nil {
		return nil, keys.ErrSessionClosed
	}
	return s.signer, nil
}

func (s *p12Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.signer = nil
	s.cert = nil
	s.chain = nil
	return nil
}
