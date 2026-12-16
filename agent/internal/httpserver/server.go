package httpserver

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"assinador/agent/internal/auth"
	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
	"assinador/agent/internal/serverapi"
	"assinador/agent/internal/signing"
	"assinador/agent/internal/ui"
	"assinador/agent/internal/workspace"
)

const (
	sessionCookieName = "assinador_local_session"
	maxUploadBytes    = 50 * 1024 * 1024 // 50 MB
)

// Server serve a interface web e a API local exclusivamente em loopback (127.0.0.1 / ::1),
// com proteção contra acesso externo, DNS rebinding e CSRF.
type Server struct {
	auth          *auth.Service
	repo          workspace.Repository
	log           *logbuf.Ring
	bootstrapCode string
	sessionToken  string
	allowedHosts  map[string]struct{}
	handler       http.Handler
}

// ValidateLoopbackAddr garante que o agente nunca abra porta em interfaces externas (ex.: 0.0.0.0).
func ValidateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("endereço inválido %q: %w", addr, err)
	}
	if host == "" {
		return errors.New("bind em todas as interfaces (0.0.0.0/::) é proibido; use 127.0.0.1 ou ::1")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("endereço %q não é loopback; acesso externo é proibido", host)
	}
	return nil
}

// New constrói o servidor HTTP endurecido para a porta efetiva do listener.
func New(actualPort int, authSvc *auth.Service, repo workspace.Repository, log *logbuf.Ring) (*Server, error) {
	bootstrapCode, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	sessionToken, err := randomHex(32)
	if err != nil {
		return nil, err
	}

	portStr := fmt.Sprintf("%d", actualPort)
	allowed := map[string]struct{}{
		"127.0.0.1:" + portStr: {},
		"localhost:" + portStr: {},
		"[::1]:" + portStr:     {},
	}

	s := &Server{
		auth:          authSvc,
		repo:          repo,
		log:           log,
		bootstrapCode: bootstrapCode,
		sessionToken:  sessionToken,
		allowedHosts:  allowed,
	}

	mux := http.NewServeMux()
	staticFS := ui.StaticFS()

	// Bootstrap de sessão local (troca o código secreto por cookie HttpOnly SameSite=Strict).
	mux.HandleFunc("GET /bootstrap", s.handleBootstrap)

	// Páginas e ativos estáticos protegidos por cookie de sessão local.
	mux.Handle("GET /static/", s.requireSession(http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))))
	mux.Handle("GET /{$}", s.requireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedFile(w, staticFS, "index.html", "text/html; charset=utf-8")
	})))
	mux.Handle("GET /log", s.requireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedFile(w, staticFS, "log.html", "text/html; charset=utf-8")
	})))

	// API local — Autenticação e Log
	mux.Handle("GET /local/api/providers", s.requireSession(http.HandlerFunc(s.handleProviders)))
	mux.Handle("GET /local/api/status", s.requireSession(http.HandlerFunc(s.handleStatus)))
	mux.Handle("POST /local/api/keystore/select", s.requireSession(http.HandlerFunc(s.handleSelectKeystore)))
	mux.Handle("GET /local/api/backend", s.requireSession(http.HandlerFunc(s.handleBackend)))
	mux.Handle("GET /local/api/tokens", s.requireSession(http.HandlerFunc(s.handleTokens)))
	mux.Handle("POST /local/api/tokens/{id}/select", s.requireSession(http.HandlerFunc(s.handleSelectToken)))
	mux.Handle("POST /local/api/login", s.requireSession(http.HandlerFunc(s.handleLogin)))
	mux.Handle("POST /local/api/logout", s.requireSession(http.HandlerFunc(s.handleLogout)))
	mux.Handle("GET /local/api/log/stream", s.requireSession(http.HandlerFunc(s.handleLogStream)))

	// API local — Gestão de Documentos e Fluxo (exige usuário autenticado)
	mux.Handle("GET /local/api/users", s.requireAuth(http.HandlerFunc(s.handleListUsers)))
	mux.Handle("GET /local/api/tree", s.requireAuth(http.HandlerFunc(s.handleTree)))
	mux.Handle("POST /local/api/documents", s.requireAuth(http.HandlerFunc(s.handleCreateDocument)))
	mux.Handle("GET /local/api/documents/{id}", s.requireAuth(http.HandlerFunc(s.handleGetDocument)))
	mux.Handle("GET /local/api/documents/{id}/download", s.requireAuth(http.HandlerFunc(s.handleDownloadDocument)))
	mux.Handle("POST /local/api/documents/{id}/sign", s.requireAuth(http.HandlerFunc(s.handleSignDocument)))
	mux.Handle("POST /local/api/documents/{id}/cancel", s.requireAuth(http.HandlerFunc(s.handleCancelDocument)))
	mux.Handle("POST /local/api/documents/{id}/recall", s.requireAuth(http.HandlerFunc(s.handleRecallDocument)))
	mux.Handle("POST /local/api/documents/{id}/resend", s.requireAuth(http.HandlerFunc(s.handleResendDocument)))
	mux.Handle("POST /local/api/documents/{id}/forward", s.requireAuth(http.HandlerFunc(s.handleForwardDocument)))
	mux.Handle("POST /local/api/documents/{id}/reinvite", s.requireAuth(http.HandlerFunc(s.handleReinviteSkipped)))

	s.handler = s.securityMiddleware(mux)
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return s.handler
}

// BootstrapCode retorna o código secreto para montar a URL inicial de abertura no navegador.
func (s *Server) BootstrapCode() string {
	return s.bootstrapCode
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackRemote(r.RemoteAddr) {
			s.log.Warnf("http", "Conexão não-loopback bloqueada: %s", r.RemoteAddr)
			http.Error(w, "Acesso permitido somente a partir de localhost.", http.StatusForbidden)
			return
		}

		if _, ok := s.allowedHosts[strings.ToLower(r.Host)]; !ok {
			s.log.Warnf("http", "Host inválido bloqueado (anti-DNS-rebinding): %q", r.Host)
			http.Error(w, "Host inválido.", http.StatusForbidden)
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			if !s.isAllowedOrigin(origin) {
				s.log.Warnf("http", "Origin não autorizado bloqueado: %q", origin)
				http.Error(w, "Origin não autorizado.", http.StatusForbidden)
				return
			}
		}

		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/local/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" {
		return false
	}
	_, ok := s.allowedHosts[strings.ToLower(u.Host)]
	return ok
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookieName)
		if err != nil || !constantTimeEqual(c.Value, s.sessionToken) {
			if strings.HasPrefix(r.URL.Path, "/local/api/") {
				writeJSONError(w, http.StatusUnauthorized, "Sessão local inválida. Abra a interface pelo link do agente.")
				return
			}
			http.Error(w, "Sessão local não autorizada. Abra a página usando a URL de inicialização exibida pelo agente.", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return s.requireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.auth.Status()
		if !st.LoggedIn || st.User == nil {
			writeJSONError(w, http.StatusUnauthorized, "É necessário autenticar-se com seu certificado digital.")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if !constantTimeEqual(code, s.bootstrapCode) {
		s.log.Warnf("http", "Tentativa de bootstrap com código inválido.")
		http.Error(w, "Código de sessão inválido.", http.StatusUnauthorized)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})

	dest := "/"
	if r.URL.Query().Get("next") == "/log" {
		dest = "/log"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *Server) handleProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": s.auth.Providers(),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.auth.Status())
}

func (s *Server) handleSelectKeystore(w http.ResponseWriter, r *http.Request) {
	src, err := s.auth.SelectKeystore(r.Context(), keys.ProviderType(r.URL.Query().Get("provider")))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, src)
}

func (s *Server) handleBackend(w http.ResponseWriter, r *http.Request) {
	hc, ok := s.repo.(interface {
		Health(ctx context.Context) serverapi.BackendHealth
	})
	if !ok {
		writeJSON(w, http.StatusOK, serverapi.BackendHealth{State: "offline"})
		return
	}
	writeJSON(w, http.StatusOK, hc.Health(r.Context()))
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.auth.DetectTokens(r.Context()))
}

func (s *Server) handleSelectToken(w http.ResponseWriter, r *http.Request) {
	src, err := s.auth.SelectToken(r.Context(), r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, src)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	st, err := s.auth.Login(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	s.auth.Logout()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.repo.ListUsers(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	tree, err := s.repo.Tree(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tree)
}

func (s *Server) handleCreateDocument(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+1024*1024)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Falha ao ler envio do documento (verifique o limite de 50 MB).")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Selecione um arquivo PDF para envio.")
		return
	}
	defer file.Close()

	pdfBytes, err := io.ReadAll(io.LimitReader(file, maxUploadBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Falha ao ler o conteúdo do arquivo.")
		return
	}
	if len(pdfBytes) > maxUploadBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "Arquivo excede o limite de 50 MB.")
		return
	}

	var signerIDs []string
	rawSigners := strings.TrimSpace(r.FormValue("signers"))
	if rawSigners == "" {
		rawSigners = "[]" // sem signatários: o documento fica com quem carregou
	}
	if err := json.Unmarshal([]byte(rawSigners), &signerIDs); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Lista de signatários inválida.")
		return
	}

	title := filepath.Base(header.Filename)
	detail, err := s.repo.CreateDocument(r.Context(), title, pdfBytes, signerIDs)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	s.log.Infof("docs", "Documento enviado: %s (%s) — %d signatário(s), detentor inicial: %s.",
		detail.Title, detail.ID, detail.TotalSteps, detail.HolderName)
	writeJSON(w, http.StatusCreated, detail)
}

func (s *Server) handleGetDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	detail, err := s.repo.GetDocument(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleDownloadDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	filename, data, err := s.repo.GetDocumentContent(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	safeName := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(filepath.Base(filename))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleSignDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	doc, err := s.repo.GetDocument(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if !doc.CanSign {
		writeDomainError(w, workspace.ErrForbidden)
		return
	}

	// Documento atual (base): o PDF preparado pelo servidor precisa começar exatamente com ele.
	_, base, err := s.repo.GetDocumentContent(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var cms []byte
	var prep workspace.PreparedSignature

	confirmMsg := fmt.Sprintf("Documento: %s\nID: %s — etapa %d de %d\n\n%s",
		doc.Title, doc.ID, doc.CurrentStep, doc.TotalSteps, auth.ReadDeclaration)
	pinReason := fmt.Sprintf("Assinar %s", doc.Title)

	// Depois do "Sim" (e do PIN, se a chave estava fechada): prepare → conferência → CMS.
	_, err = s.auth.UsePrivateKey(r.Context(), confirmMsg, pinReason, func(cert *x509.Certificate, chain []*x509.Certificate, signer crypto.Signer) error {
		if err := keys.VerifyPrivateKeyPossession(cert, signer); err != nil {
			return err
		}
		p, perr := s.repo.PrepareSignature(r.Context(), id, keys.ExtractIdentity(cert).FingerprintSHA256)
		if perr != nil {
			return perr
		}
		content, verr := signing.VerifyPrepared(base, p.BaseSHA256, p.PreparedPDF)
		if verr != nil {
			s.log.Errorf("sign", "PDF preparado recusado: %v", verr)
			return verr
		}
		c, cerr := signing.BuildCMS(content, cert, chain, signer)
		if cerr != nil {
			return cerr
		}
		prep, cms = p, c
		return nil
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	updated, err := s.repo.FinalizeSignature(r.Context(), id, prep.LeaseID, cms)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if updated.Status == workspace.StatusCompleted {
		s.log.Infof("sign", "Documento assinado e CONCLUÍDO: %s (%s) — devolvido ao remetente %s.",
			updated.Title, updated.ID, updated.HolderName)
	} else {
		s.log.Infof("sign", "Documento assinado: %s (%s) — encaminhado automaticamente para %s (etapa %d/%d).",
			updated.Title, updated.ID, updated.HolderName, updated.CurrentStep, updated.TotalSteps)
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleCancelDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, err := s.repo.CancelDocument(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.log.Infof("workflow", "Fluxo cancelado pelo remetente: %s (%s).", updated.Title, updated.ID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRecallDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, err := s.repo.RecallDocument(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.log.Infof("workflow", "Documento recolhido pelo remetente: %s (%s).", updated.Title, updated.ID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleResendDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, err := s.repo.ResendDocument(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.log.Infof("workflow", "Documento reenviado pelo remetente: %s (%s) → detentor %s.", updated.Title, updated.ID, updated.HolderName)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleForwardDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, err := s.repo.ForwardDocument(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.log.Infof("workflow", "Etapa pulada e documento encaminhado ao próximo: %s (%s) → detentor %s (%s).",
		updated.Title, updated.ID, updated.HolderName, updated.Status)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleReinviteSkipped(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		UserID string `json:"userId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.UserID == "" {
		writeJSONError(w, http.StatusBadRequest, "Informe o signatário pulado (userId).")
		return
	}
	updated, err := s.repo.ReinviteSkipped(r.Context(), id, body.UserID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.log.Infof("workflow", "Signatário pulado reincluído no fluxo pelo remetente: %s (%s) → detentor atual %s.",
		updated.Title, updated.ID, updated.HolderName)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleLogStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming SSE não suportado.", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")

	snapshot, ch, unsub := s.log.Subscribe()
	defer unsub()

	sendEntry := func(e logbuf.Entry) bool {
		b, err := json.Marshal(e)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	for _, e := range snapshot {
		if !sendEntry(e) {
			return
		}
	}

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case e, open := <-ch:
			if !open {
				return
			}
			if !sendEntry(e) {
				return
			}
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeDomainError(w http.ResponseWriter, err error) {
	var srvErr *serverapi.ServerError
	if errors.As(err, &srvErr) {
		status := srvErr.StatusCode
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		writeJSONError(w, status, srvErr.Message)
		return
	}

	switch {
	case errors.Is(err, auth.ErrNoKeystoreSelected),
		errors.Is(err, workspace.ErrInvalidPDF),
		errors.Is(err, workspace.ErrInvalidSigners),
		errors.Is(err, workspace.ErrStepNotSkipped):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, workspace.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, workspace.ErrForbidden):
		writeJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, workspace.ErrInvalidState),
		errors.Is(err, workspace.ErrNoSlotsAvailable),
		errors.Is(err, signing.ErrPreparedMismatch),
		errors.Is(err, keys.ErrDialogCanceled),
		errors.Is(err, keys.ErrTokenRemoved):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, keys.ErrPINLocked):
		writeJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, keys.ErrInvalidPIN),
		errors.Is(err, auth.ErrTooManyPINAttempts),
		errors.Is(err, session.ErrCertificateMismatch),
		errors.Is(err, keys.ErrKeyMismatch),
		errors.Is(err, session.ErrNotLoggedIn):
		writeJSONError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, keys.ErrCertificateExpired),
		errors.Is(err, keys.ErrInvalidKeystore),
		errors.Is(err, keys.ErrUnsupportedKeyType),
		errors.Is(err, keys.ErrNoTokenKey):
		writeJSONError(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, keys.ErrNotImplemented):
		writeJSONError(w, http.StatusNotImplemented, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func serveEmbeddedFile(w http.ResponseWriter, fsys fs.FS, name, contentType string) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		http.Error(w, "Arquivo não encontrado.", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func isLoopbackRemote(remoteAddr string) bool {
	if remoteAddr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
