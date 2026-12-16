package serverapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"sync"
	"time"

	"assinador/agent/internal/keys"
	"assinador/agent/internal/logbuf"
	"assinador/agent/internal/workspace"
)

// Client comunica o agente local com o servidor backend Java Spring Boot via HTTP/HTTPS,
// implementando autenticação por desafio-resposta (certificado + chave pública) e workspace.Repository.
type Client struct {
	baseURL string
	http    *http.Client
	log     *logbuf.Ring

	mu          sync.RWMutex
	accessToken string
	initialTree *workspace.TreeResponse
}

// LoginResult representa o retorno do backend após validação do certificado e autocadastro/consulta.
type LoginResult struct {
	NewlyRegistered bool
	User            workspace.User
	FolderCount     int
}

// ServerError preserva o código HTTP e a mensagem retornada pelo backend.
type ServerError struct {
	StatusCode int
	Message    string
}

func (e *ServerError) Error() string {
	return e.Message
}

func NewClient(baseURL string, log *logbuf.Ring) *Client {
	return &Client{
		baseURL: baseURL,
		http: &http.Client{
			Timeout: 30 * time.Second,
		},
		log: log,
	}
}

func (c *Client) BaseURL() string {
	return c.baseURL
}

// BackendHealth resume se o servidor responde.
type BackendHealth struct {
	State string `json:"state"` // "online" | "degradado" | "offline"
	URL   string `json:"url"`
}

// Health consulta /actuator/health do servidor com prazo curto (não exige login).
func (c *Client) Health(ctx context.Context) BackendHealth {
	h := BackendHealth{State: "offline", URL: c.baseURL}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/actuator/health", nil)
	if err != nil {
		return h
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return h
	}
	defer resp.Body.Close()
	var body struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body)
	if resp.StatusCode == http.StatusOK && body.Status == "UP" {
		h.State = "online"
	} else {
		h.State = "degradado" // responde, mas com problema (ex.: banco fora)
	}
	return h
}

// Authenticate executa o desafio-resposta com o backend, enviando certificado X.509,
// cadeia e chave pública (PEM), recebe o token de acesso e a árvore atual do servidor.
func (c *Client) Authenticate(ctx context.Context, sess keys.KeySession) (LoginResult, error) {
	// 1. Solicita desafio (nonce aleatório) ao backend.
	var challenge struct {
		Nonce     string    `json:"nonce"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/auth/challenge", nil, &challenge, false); err != nil {
		return LoginResult{}, err
	}

	nonceBytes, err := base64.StdEncoding.DecodeString(challenge.Nonce)
	if err != nil || len(nonceBytes) == 0 {
		return LoginResult{}, errors.New("servidor retornou nonce inválido")
	}

	// 2. Assina o nonce com a chave privada aberta do keystore.
	signer, err := sess.Signer()
	if err != nil {
		return LoginResult{}, err
	}
	cert := sess.Certificate()
	sigBytes, err := signNonce(cert, signer, nonceBytes)
	if err != nil {
		return LoginResult{}, fmt.Errorf("falha ao assinar desafio do servidor: %w", err)
	}

	// 3. Codifica certificado, cadeia e chave pública em PEM.
	certPEM := encodeCertPEM(cert)
	pubDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return LoginResult{}, fmt.Errorf("falha ao exportar chave pública: %w", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	chain := sess.Chain()
	chainPEM := make([]string, 0, len(chain))
	for _, ca := range chain {
		chainPEM = append(chainPEM, encodeCertPEM(ca))
	}

	// 4. Envia ao backend para validação, verificação/autocadastro por CPF e obtenção da árvore.
	reqBody := map[string]any{
		"certificatePem":  certPEM,
		"chainPem":        chainPEM,
		"publicKeyPem":    pubPEM,
		"nonce":           challenge.Nonce,
		"signatureBase64": base64.StdEncoding.EncodeToString(sigBytes),
	}

	var resp struct {
		AccessToken     string                 `json:"accessToken"`
		NewlyRegistered bool                   `json:"newlyRegistered"`
		User            workspace.User         `json:"user"`
		Tree            workspace.TreeResponse `json:"tree"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/auth/login", reqBody, &resp, false); err != nil {
		return LoginResult{}, err
	}
	if resp.AccessToken == "" {
		return LoginResult{}, errors.New("servidor não retornou token de autenticação")
	}

	treeCopy := resp.Tree
	c.mu.Lock()
	c.accessToken = resp.AccessToken
	c.initialTree = &treeCopy
	c.mu.Unlock()

	if c.log != nil {
		statusCadastro := "usuário já cadastrado"
		if resp.NewlyRegistered {
			statusCadastro = "autocadastro realizado"
		}
		c.log.Infof("backend", "Servidor %s confirmou autenticação de %s (%s) e retornou árvore com %d pasta(s).",
			c.baseURL, resp.User.FullName, statusCadastro, len(resp.Tree.Folders))
	}

	return LoginResult{
		NewlyRegistered: resp.NewlyRegistered,
		User:            resp.User,
		FolderCount:     len(resp.Tree.Folders),
	}, nil
}

// Logout notifica o servidor (melhor esforço) e limpa o token de sessão da memória.
func (c *Client) Logout(ctx context.Context) {
	c.mu.Lock()
	token := c.accessToken
	c.accessToken = ""
	c.initialTree = nil
	c.mu.Unlock()

	if token == "" {
		return
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(lctx, http.MethodPost, c.baseURL+"/api/auth/logout", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.http.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

// ---------- Implementação de workspace.Repository ----------

func (c *Client) ListUsers(ctx context.Context) ([]workspace.User, error) {
	var resp struct {
		Users []workspace.User `json:"users"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/users", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Users, nil
}

func (c *Client) Tree(ctx context.Context) (workspace.TreeResponse, error) {
	// Usa a árvore recebida no login na primeira carga imediata; depois sempre consulta ao vivo.
	c.mu.Lock()
	if c.initialTree != nil {
		t := *c.initialTree
		c.initialTree = nil
		c.mu.Unlock()
		return t, nil
	}
	c.mu.Unlock()

	var resp workspace.TreeResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/tree", nil, &resp, true); err != nil {
		return workspace.TreeResponse{}, err
	}
	return resp, nil
}

func (c *Client) GetDocument(ctx context.Context, docID string) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	err := c.doJSON(ctx, http.MethodGet, "/api/documents/"+url.PathEscape(docID), nil, &resp, true)
	return resp, err
}

func (c *Client) GetDocumentContent(ctx context.Context, docID string) (string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/documents/"+url.PathEscape(docID)+"/content", nil)
	if err != nil {
		return "", nil, err
	}
	c.attachAuthHeader(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", nil, c.wrapNetworkErr(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, parseHTTPError(resp)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, err
	}
	filename := docID + ".pdf"
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		if _, params, perr := mime.ParseMediaType(cd); perr == nil && params["filename"] != "" {
			filename = params["filename"]
		}
	}
	return filename, data, nil
}

func (c *Client) CreateDocument(ctx context.Context, title string, pdfBytes []byte, signerIDs []string) (workspace.DocumentDetail, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	part, err := mw.CreateFormFile("file", title)
	if err != nil {
		return workspace.DocumentDetail{}, err
	}
	if _, err := part.Write(pdfBytes); err != nil {
		return workspace.DocumentDetail{}, err
	}
	if signerIDs == nil {
		signerIDs = []string{}
	}
	signersJSON, err := json.Marshal(signerIDs)
	if err != nil {
		return workspace.DocumentDetail{}, err
	}
	if err := mw.WriteField("signers", string(signersJSON)); err != nil {
		return workspace.DocumentDetail{}, err
	}
	if err := mw.Close(); err != nil {
		return workspace.DocumentDetail{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/documents", &buf)
	if err != nil {
		return workspace.DocumentDetail{}, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")
	c.attachAuthHeader(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return workspace.DocumentDetail{}, c.wrapNetworkErr(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return workspace.DocumentDetail{}, parseHTTPError(resp)
	}

	var detail workspace.DocumentDetail
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		return workspace.DocumentDetail{}, err
	}
	return detail, nil
}

func (c *Client) PrepareSignature(ctx context.Context, docID string, certFingerprint string) (workspace.PreparedSignature, error) {
	var resp workspace.PreparedSignature
	body := map[string]any{"certFingerprint": certFingerprint}
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/signatures/prepare", body, &resp, true)
	return resp, err
}

// FinalizeSignature só é chamado depois que o usuário aceitou a declaração de leitura na janela nativa.
func (c *Client) FinalizeSignature(ctx context.Context, docID string, leaseID string, cms []byte) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	body := map[string]any{
		"leaseId":                 leaseID,
		"cmsBase64":               base64.StdEncoding.EncodeToString(cms),
		"readDeclarationAccepted": true,
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/signatures/finalize", body, &resp, true)
	return resp, err
}

func (c *Client) CancelDocument(ctx context.Context, docID string) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/cancel", nil, &resp, true)
	return resp, err
}

func (c *Client) RecallDocument(ctx context.Context, docID string) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/recall", nil, &resp, true)
	return resp, err
}

func (c *Client) ResendDocument(ctx context.Context, docID string) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/resend", nil, &resp, true)
	return resp, err
}

func (c *Client) ForwardDocument(ctx context.Context, docID string) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/forward", nil, &resp, true)
	return resp, err
}

func (c *Client) ReinviteSkipped(ctx context.Context, docID string, userID string) (workspace.DocumentDetail, error) {
	var resp workspace.DocumentDetail
	err := c.doJSON(ctx, http.MethodPost, "/api/documents/"+url.PathEscape(docID)+"/reinvite", map[string]string{"userId": userID}, &resp, true)
	return resp, err
}

// ---------- Auxiliares HTTP & Cripto ----------

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any, withAuth bool) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withAuth {
		c.attachAuthHeader(req)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return c.wrapNetworkErr(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseHTTPError(resp)
	}
	if respOut != nil {
		if err := json.NewDecoder(resp.Body).Decode(respOut); err != nil {
			return fmt.Errorf("resposta inválida do servidor: %w", err)
		}
	}
	return nil
}

func (c *Client) attachAuthHeader(req *http.Request) {
	c.mu.RLock()
	token := c.accessToken
	c.mu.RUnlock()
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func (c *Client) wrapNetworkErr(err error) error {
	return &ServerError{
		StatusCode: http.StatusBadGateway,
		Message:    fmt.Sprintf("Não foi possível comunicar com o servidor em %s: %v", c.baseURL, err),
	}
}

func parseHTTPError(resp *http.Response) error {
	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&payload)
	msg := payload.Error
	if msg == "" {
		msg = payload.Message
	}
	if msg == "" {
		msg = fmt.Sprintf("erro retornado pelo servidor (HTTP %d)", resp.StatusCode)
	}
	return &ServerError{StatusCode: resp.StatusCode, Message: msg}
}

func encodeCertPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func signNonce(cert *x509.Certificate, signer crypto.Signer, nonce []byte) ([]byte, error) {
	if _, ok := cert.PublicKey.(ed25519.PublicKey); ok {
		return signer.Sign(rand.Reader, nonce, crypto.Hash(0))
	}
	digest := sha256.Sum256(nonce)
	return signer.Sign(rand.Reader, digest[:], crypto.SHA256)
}
