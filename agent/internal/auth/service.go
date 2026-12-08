package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"assinador/agent/internal/dialogs"
	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
)

const (
	maxPINAttempts = 3
	dialogTimeout  = 2 * time.Minute
)

var (
	ErrNoKeystoreSelected = errors.New("nenhum keystore selecionado; clique no ícone para escolher seu certificado")
	ErrTooManyPINAttempts = errors.New("número máximo de tentativas de senha excedido")
)

// Service orquestra a seleção do keystore e o login com comprovação criptográfica
// da posse da chave privada.
type Service struct {
	registry *keys.Registry
	sessions *session.Manager
	dialogs  *dialogs.Native
	log      *logbuf.Ring
}

func NewService(registry *keys.Registry, sessions *session.Manager, dlg *dialogs.Native, log *logbuf.Ring) *Service {
	return &Service{
		registry: registry,
		sessions: sessions,
		dialogs:  dlg,
		log:      log,
	}
}

func (s *Service) Providers() []keys.ProviderInfo {
	return s.registry.List()
}

func (s *Service) Status() session.Status {
	return s.sessions.Status()
}

// SelectKeystore abre o seletor nativo do provedor e guarda a referência em memória.
func (s *Service) SelectKeystore(ctx context.Context, providerType keys.ProviderType) (keys.KeySource, error) {
	if providerType == "" {
		providerType = keys.ProviderPKCS12
	}
	provider, err := s.registry.Get(providerType)
	if err != nil {
		return keys.KeySource{}, err
	}
	if !provider.Available() {
		return keys.KeySource{}, keys.ErrNotImplemented
	}

	dctx, cancel := context.WithTimeout(ctx, dialogTimeout)
	defer cancel()

	sources, err := provider.Discover(dctx)
	if err != nil {
		if errors.Is(err, keys.ErrDialogCanceled) {
			s.log.Infof("auth", "Seleção de keystore cancelada pelo usuário.")
		} else {
			s.log.Errorf("auth", "Falha ao selecionar keystore: %v", err)
		}
		return keys.KeySource{}, err
	}
	if len(sources) == 0 {
		return keys.KeySource{}, keys.ErrDialogCanceled
	}

	src := sources[0]
	s.sessions.SelectSource(src)
	s.log.Infof("auth", "Keystore selecionado (%s): %s", src.Type, src.Label)
	return src, nil
}

// Login solicita o PIN via janela nativa, abre o keystore, valida a posse da chave privada
// (desafio-resposta criptográfico) e registra o nome completo do usuário no log interno.
func (s *Service) Login(ctx context.Context) (session.Status, error) {
	src, ok := s.sessions.SelectedSource()
	if !ok {
		return session.Status{}, ErrNoKeystoreSelected
	}

	provider, err := s.registry.Get(src.Type)
	if err != nil {
		return session.Status{}, err
	}
	if !provider.Available() {
		return session.Status{}, keys.ErrNotImplemented
	}

	sess, err := s.openWithPINRetries(ctx, provider, src, "Entrar no sistema (comprovar posse da chave)")
	if err != nil {
		return session.Status{}, err
	}

	cert := sess.Certificate()
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		_ = sess.Close()
		s.log.Warnf("auth", "Login recusado: certificado fora da validade (%s a %s).",
			cert.NotBefore.Format("02/01/2006"), cert.NotAfter.Format("02/01/2006"))
		return session.Status{}, keys.ErrCertificateExpired
	}

	id := s.sessions.Login(sess, src)

	if id.MaskedCPF != "" {
		s.log.Infof("auth", "Login autenticado com sucesso — Usuário: %s (CPF %s, Emissor: %s, fp=%s)",
			id.FullName, id.MaskedCPF, id.IssuerCN, keys.ShortFingerprint(id.FingerprintSHA256))
	} else {
		s.log.Infof("auth", "Login autenticado com sucesso — Usuário: %s (Emissor: %s, fp=%s)",
			id.FullName, id.IssuerCN, keys.ShortFingerprint(id.FingerprintSHA256))
	}

	return s.sessions.Status(), nil
}

// Logout fecha o keystore e encerra a sessão do usuário.
func (s *Service) Logout() {
	prev := s.sessions.Logout()
	if prev != nil {
		s.log.Infof("auth", "Logout efetuado para %s; keystore fechado.", prev.FullName)
	}
}

func (s *Service) openWithPINRetries(ctx context.Context, provider keys.KeyProvider, src keys.KeySource, reason string) (keys.KeySession, error) {
	currentReason := reason
	for attempt := 1; attempt <= maxPINAttempts; attempt++ {
		dctx, cancel := context.WithTimeout(ctx, dialogTimeout)
		pin, err := s.dialogs.PromptPIN(dctx, src.Label, currentReason)
		cancel()
		if err != nil {
			if errors.Is(err, keys.ErrDialogCanceled) {
				s.log.Infof("auth", "Entrada de senha cancelada pelo usuário.")
			} else {
				s.log.Errorf("auth", "Erro ao solicitar senha na janela nativa: %v", err)
			}
			return nil, err
		}

		sess, openErr := provider.Open(ctx, src, pin)
		clear(pin)

		if openErr == nil {
			return sess, nil
		}

		if errors.Is(openErr, keys.ErrInvalidPIN) {
			s.log.Warnf("auth", "Senha (PIN) incorreta para o keystore %s (tentativa %d/%d).", src.Label, attempt, maxPINAttempts)
			currentReason = fmt.Sprintf("Senha incorreta! Tentativa %d de %d — %s", attempt+1, maxPINAttempts, reason)
			continue
		}

		s.log.Errorf("auth", "Erro ao abrir keystore %s: %v", src.Label, openErr)
		return nil, openErr
	}

	s.log.Warnf("auth", "Limite de tentativas de senha atingido para o keystore %s.", src.Label)
	return nil, ErrTooManyPINAttempts
}
