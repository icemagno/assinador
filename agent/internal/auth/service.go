package auth

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"assinador/agent/internal/dialogs"
	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
	"assinador/agent/internal/serverapi"
)

// ReadDeclaration é o termo exibido na janela nativa de toda assinatura de documento.
// O signatário não é obrigado a abrir o PDF no sistema, mas, ao assinar, declara que o leu.
const ReadDeclaration = "DECLARAÇÃO DE LEITURA E CONCORDÂNCIA\n\n" +
	"Ao confirmar esta assinatura, declaro que LI INTEGRALMENTE o documento acima e que " +
	"concordo com o seu conteúdo. Estou ciente de que esta assinatura digital tem validade " +
	"jurídica e de que a alegação de não ter lido o documento NÃO será aceita como justificativa."

const (
	maxPINAttempts = 3
	dialogTimeout  = 2 * time.Minute
)

var (
	ErrNoKeystoreSelected = errors.New("nenhum keystore selecionado; clique no ícone para escolher seu certificado")
	ErrTooManyPINAttempts = errors.New("número máximo de tentativas de senha excedido")
)

// Service orquestra a seleção do keystore, o login com comprovação criptográfica
// local e no servidor backend, e o uso da chave privada dentro da tolerância de 1 minuto.
type Service struct {
	registry *keys.Registry
	sessions *session.Manager
	dialogs  *dialogs.Native
	backend  *serverapi.Client
	log      *logbuf.Ring
}

func NewService(registry *keys.Registry, sessions *session.Manager, dlg *dialogs.Native, backend *serverapi.Client, log *logbuf.Ring) *Service {
	return &Service{
		registry: registry,
		sessions: sessions,
		dialogs:  dlg,
		backend:  backend,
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
	if providerType == keys.ProviderPKCS11 {
		return keys.KeySource{}, errors.New("token USB: use a detecção automática")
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

// TokenScan é o resultado da detecção de tokens USB.
type TokenScan struct {
	Available bool             `json:"available"` // há biblioteca PKCS#11 instalada
	Tokens    []keys.KeySource `json:"tokens"`
	Error     string           `json:"error,omitempty"`
}

// DetectTokens lista os tokens USB conectados agora (sem PIN). A interface chama
// periodicamente para perceber a inserção e a remoção do token.
func (s *Service) DetectTokens(ctx context.Context) TokenScan {
	provider, err := s.registry.Get(keys.ProviderPKCS11)
	if err != nil || !provider.Available() {
		return TokenScan{Tokens: []keys.KeySource{}}
	}
	tokens, err := provider.Discover(ctx)
	scan := TokenScan{Available: true, Tokens: tokens}
	if scan.Tokens == nil {
		scan.Tokens = []keys.KeySource{}
	}
	if err != nil {
		scan.Error = err.Error()
	}
	return scan
}

// SelectToken escolhe o token detectado (pelo id) como origem da chave. Daí em diante
// o login segue exatamente o mesmo caminho do arquivo PKCS#12.
func (s *Service) SelectToken(ctx context.Context, id string) (keys.KeySource, error) {
	for _, t := range s.DetectTokens(ctx).Tokens {
		if t.ID == id {
			s.sessions.SelectSource(t)
			s.log.Infof("auth", "Token selecionado: %s", t.Label)
			return t, nil
		}
	}
	return keys.KeySource{}, keys.ErrTokenRemoved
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

	// Envia certificado, cadeia, chave pública e assinatura do desafio ao servidor backend.
	if s.backend != nil {
		if _, err := s.backend.Authenticate(ctx, sess); err != nil {
			_ = sess.Close()
			s.log.Errorf("auth", "Falha na autenticação junto ao backend (%s): %v", s.backend.BaseURL(), err)
			return session.Status{}, err
		}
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

// Logout notifica o servidor, fecha o keystore e encerra a sessão do usuário.
func (s *Service) Logout() {
	if s.backend != nil {
		s.backend.Logout(context.Background())
	}
	prev := s.sessions.Logout()
	if prev != nil {
		s.log.Infof("auth", "Logout efetuado para %s; keystore fechado.", prev.FullName)
	}
}

// UsePrivateKey executa uma operação criptográfica (ex.: assinatura de documento):
//   - Sempre exibe antes a janela nativa de confirmação com confirmMessage (titularidade +
//     declaração de leitura). Sem o "sim" do usuário, nada é assinado.
//   - Se o keystore ainda está aberto (< 60 s): executa fn com a chave privada e reinicia o contador.
//   - Se o keystore expirou (> 60 s): solicita a senha (PIN) novamente na janela nativa SEM logout,
//     mostrando pinReason, verifica que o certificado é do mesmo usuário logado, executa fn e
//     reinicia o contador para 60 s.
func (s *Service) UsePrivateKey(ctx context.Context, confirmMessage, pinReason string, fn func(cert *x509.Certificate, chain []*x509.Certificate, signer crypto.Signer) error) (bool, error) {
	st := s.sessions.Status()
	if !st.LoggedIn || st.User == nil {
		return false, session.ErrNotLoggedIn
	}

	reauthenticated := false

	dctx, cancel := context.WithTimeout(ctx, dialogTimeout)
	confirmed, err := s.dialogs.ConfirmAction(
		dctx,
		"Assinador Digital — Confirmar Assinatura",
		fmt.Sprintf("Eu, %s, titular do certificado digital, desejo assinar:\n\n%s", st.User.FullName, confirmMessage),
	)
	cancel()
	if err != nil {
		s.log.Errorf("auth", "Erro na janela de confirmação: %v", err)
		return false, err
	}
	if !confirmed {
		s.log.Infof("auth", "Assinatura cancelada na confirmação por %s.", st.User.FullName)
		return false, keys.ErrDialogCanceled
	}
	s.log.Infof("auth", "Declaração de leitura aceita por %s.", st.User.FullName)

	err = s.sessions.Use(fn)
	if errors.Is(err, session.ErrKeyLocked) {
		src, ok := s.sessions.SelectedSource()
		if !ok {
			return false, ErrNoKeystoreSelected
		}
		provider, perr := s.registry.Get(src.Type)
		if perr != nil {
			return false, perr
		}

		s.log.Infof("auth", "Keystore expirado (> 1 min) para %s; solicitando PIN novamente sem logout.", st.User.FullName)
		sess, oerr := s.openWithPINRetries(ctx, provider, src, pinReason)
		if oerr != nil {
			return false, oerr
		}
		if uerr := s.sessions.Unlock(sess); uerr != nil {
			s.log.Warnf("auth", "Reabertura recusada para %s: %v", st.User.FullName, uerr)
			return false, uerr
		}
		reauthenticated = true
		err = s.sessions.Use(fn)
	}

	if err != nil {
		s.log.Errorf("auth", "Falha ao utilizar chave privada: %v", err)
		return reauthenticated, err
	}

	if reauthenticated {
		s.log.Infof("auth", "Keystore reaberto com PIN para %s; chave privada utilizada e TTL reiniciado.", st.User.FullName)
	} else {
		s.log.Infof("auth", "Titularidade confirmada para %s; chave privada utilizada e TTL reiniciado.", st.User.FullName)
	}
	return reauthenticated, nil
}

func (s *Service) openWithPINRetries(ctx context.Context, provider keys.KeyProvider, src keys.KeySource, reason string) (keys.KeySession, error) {
	if pm, ok := provider.(keys.PINManager); ok && pm.ManagesPIN() {
		sess, err := provider.Open(ctx, src, nil)
		if err != nil {
			s.log.Errorf("auth", "Erro ao abrir %s: %v", src.Label, err)
		}
		return sess, err
	}

	currentReason := reason
	warner, _ := provider.(keys.PINWarner)
	for attempt := 1; attempt <= maxPINAttempts; attempt++ {
		prompt := currentReason
		if warner != nil {
			if w := warner.PINWarning(src); w != "" {
				prompt = w + "\n\n" + prompt
			}
		}
		dctx, cancel := context.WithTimeout(ctx, dialogTimeout)
		pin, err := s.dialogs.PromptPIN(dctx, src.Label, prompt)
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
