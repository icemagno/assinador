//go:build !windows

package winstore

import (
	"context"

	"assinador/agent/internal/keys"
)

// Foreground executa fn trazendo para frente as janelas nativas que ela abrir.
type Foreground func(fn func())

// Provider fora do Windows: indisponível.
type Provider struct{}

func New(Foreground) *Provider { return &Provider{} }

func (p *Provider) Type() keys.ProviderType { return keys.ProviderWindows }
func (p *Provider) DisplayName() string     { return "Certificado instalado no Windows" }
func (p *Provider) Available() bool         { return false }
func (p *Provider) ManagesPIN() bool        { return true }

func (p *Provider) Discover(context.Context) ([]keys.KeySource, error) {
	return nil, keys.ErrNotImplemented
}

func (p *Provider) Open(context.Context, keys.KeySource, []byte) (keys.KeySession, error) {
	return nil, keys.ErrNotImplemented
}
