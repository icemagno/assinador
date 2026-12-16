package session

import (
	"crypto"
	"crypto/x509"
	"errors"
	"math"
	"sync"
	"time"

	"assinador/agent/internal/keys"
)

const DefaultTTL = 60 * time.Second

var (
	ErrNotLoggedIn         = errors.New("nenhum usuário autenticado")
	ErrKeyLocked           = errors.New("keystore fechado: é necessário informar o PIN novamente")
	ErrCertificateMismatch = errors.New("o certificado selecionado não pertence ao usuário autenticado")
)

// Status resume o estado atual da sessão da aplicação e da sessão de chave.
type Status struct {
	LoggedIn         bool            `json:"loggedIn"`
	KeyOpen          bool            `json:"keyOpen"`
	SecondsLeft      int             `json:"secondsLeft"`
	SelectedKeystore string          `json:"selectedKeystore,omitempty"`
	ProviderType     string          `json:"providerType,omitempty"`
	User             *keys.Identity  `json:"user,omitempty"`
}

// Manager controla o ciclo de vida da chave aberta com TTL deslizante (padrão: 60 s).
// A expiração da chave NÃO efetua logout: o usuário permanece autenticado e apenas
// precisa reabrir o keystore (com PIN) na próxima operação que exigir a chave privada.
type Manager struct {
	mu             sync.Mutex
	ttl            time.Duration
	now            func() time.Time
	onAutoLock     func(identity keys.Identity)
	selectedSource *keys.KeySource
	loggedInUser   *keys.Identity
	activeSession  keys.KeySession
	expiresAt      time.Time
	timer          *time.Timer
}

// Option permite customizar o Manager (útil para testes determinísticos).
type Option func(*Manager)

func WithClock(now func() time.Time) Option {
	return func(m *Manager) {
		if now != nil {
			m.now = now
		}
	}
}

func WithOnAutoLock(fn func(identity keys.Identity)) Option {
	return func(m *Manager) {
		m.onAutoLock = fn
	}
}

func NewManager(ttl time.Duration, opts ...Option) *Manager {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	m := &Manager{
		ttl: ttl,
		now: time.Now,
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// SelectSource guarda em memória o keystore escolhido pelo usuário.
func (m *Manager) SelectSource(src keys.KeySource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := src
	m.selectedSource = &copied
}

// SelectedSource retorna o keystore atualmente selecionado.
func (m *Manager) SelectedSource() (keys.KeySource, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.selectedSource == nil {
		return keys.KeySource{}, false
	}
	return *m.selectedSource, true
}

// Login estabelece a sessão do usuário autenticado e abre a janela deslizante de 60 s.
func (m *Manager) Login(sess keys.KeySession, src keys.KeySource) keys.Identity {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.closeSessionLocked()

	id := keys.ExtractIdentity(sess.Certificate())
	copiedSrc := src
	m.selectedSource = &copiedSrc
	m.loggedInUser = &id
	m.activeSession = sess
	m.armTimerLocked()

	return id
}

// Unlock reabre o keystore após expiração do TTL sem deslogar o usuário,
// garantindo que o certificado pertence exatamente ao mesmo usuário logado.
func (m *Manager) Unlock(sess keys.KeySession) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.loggedInUser == nil {
		_ = sess.Close()
		return ErrNotLoggedIn
	}
	newID := keys.ExtractIdentity(sess.Certificate())
	if newID.FingerprintSHA256 != m.loggedInUser.FingerprintSHA256 {
		_ = sess.Close()
		return ErrCertificateMismatch
	}

	m.closeSessionLocked()
	m.activeSession = sess
	m.armTimerLocked()
	return nil
}

// Use executa uma operação criptográfica usando a chave privada aberta e reinicia
// o TTL de 60 s. Retorna ErrKeyLocked se o keystore estiver fechado ou expirado.
// chain traz os certificados da cadeia guardados no keystore (sem o do titular).
func (m *Manager) Use(fn func(cert *x509.Certificate, chain []*x509.Certificate, signer crypto.Signer) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.loggedInUser == nil {
		return ErrNotLoggedIn
	}
	if m.activeSession == nil || !m.now().Before(m.expiresAt) {
		m.closeSessionLocked()
		return ErrKeyLocked
	}
	signer, err := m.activeSession.Signer()
	if err != nil {
		m.closeSessionLocked()
		return ErrKeyLocked
	}
	cert := m.activeSession.Certificate()

	if err := fn(cert, m.activeSession.Chain(), signer); err != nil {
		return err
	}

	// Reinicia a tolerância de 1 minuto a cada utilização da chave privada.
	m.armTimerLocked()
	return nil
}

// IsKeyOpen informa se a chave privada está atualmente aberta dentro da janela de TTL.
func (m *Manager) IsKeyOpen() bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeSession == nil {
		return false
	}
	if !m.now().Before(m.expiresAt) {
		m.closeSessionLocked()
		return false
	}
	return true
}

// Lock fecha o keystore em memória sem fazer logout do usuário.
func (m *Manager) Lock() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeSessionLocked()
}

// Logout fecha o keystore e limpa o usuário autenticado.
func (m *Manager) Logout() *keys.Identity {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.loggedInUser
	m.closeSessionLocked()
	m.loggedInUser = nil
	return prev
}

// Status retorna uma fotografia segura do estado da sessão para a UI.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeSession != nil && !m.now().Before(m.expiresAt) {
		m.closeSessionLocked()
	}

	st := Status{
		LoggedIn: m.loggedInUser != nil,
		KeyOpen:  m.activeSession != nil,
	}
	if m.selectedSource != nil {
		st.SelectedKeystore = m.selectedSource.Label
		st.ProviderType = string(m.selectedSource.Type)
	}
	if m.loggedInUser != nil {
		u := *m.loggedInUser
		st.User = &u
	}
	if m.activeSession != nil {
		rem := m.expiresAt.Sub(m.now())
		if rem > 0 {
			st.SecondsLeft = int(math.Ceil(rem.Seconds()))
		}
	}
	return st
}

func (m *Manager) armTimerLocked() {
	if m.timer != nil {
		m.timer.Stop()
	}
	m.expiresAt = m.now().Add(m.ttl)
	expectedExpires := m.expiresAt
	m.timer = time.AfterFunc(m.ttl, func() {
		m.handleTimerFired(expectedExpires)
	})
}

func (m *Manager) handleTimerFired(expectedExpires time.Time) {
	m.mu.Lock()
	if m.activeSession == nil || !m.expiresAt.Equal(expectedExpires) {
		m.mu.Unlock()
		return
	}
	var id keys.Identity
	hasUser := m.loggedInUser != nil
	if hasUser {
		id = *m.loggedInUser
	}
	m.closeSessionLocked()
	cb := m.onAutoLock
	m.mu.Unlock()

	if cb != nil && hasUser {
		cb(id)
	}
}

func (m *Manager) closeSessionLocked() {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if m.activeSession != nil {
		_ = m.activeSession.Close()
		m.activeSession = nil
	}
	m.expiresAt = time.Time{}
}
