package httpserver_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"assinador/agent/internal/auth"
	"assinador/agent/internal/httpserver"
	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/pkcs12"
	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
	"assinador/agent/internal/serverapi"
)

func TestValidateLoopbackAddr(t *testing.T) {
	valid := []string{"127.0.0.1:47801", "localhost:47801", "[::1]:47801"}
	for _, a := range valid {
		if err := httpserver.ValidateLoopbackAddr(a); err != nil {
			t.Fatalf("endereço loopback válido %q foi rejeitado: %v", a, err)
		}
	}

	invalid := []string{"0.0.0.0:47801", ":47801", "192.168.1.10:47801", "[::]:47801"}
	for _, a := range invalid {
		if err := httpserver.ValidateLoopbackAddr(a); err == nil {
			t.Fatalf("endereço externo %q deveria ter sido rejeitado", a)
		}
	}
}

func TestSecurityMiddlewaresAndBootstrap(t *testing.T) {
	log := logbuf.New(200, nil)
	reg := keys.NewRegistry()
	reg.Register(pkcs12.New(nil))
	sessMgr := session.NewManager(60 * time.Second)
	backend := serverapi.NewClient("http://127.0.0.1:8080", log)
	authSvc := auth.NewService(reg, sessMgr, nil, backend, log)

	srv, err := httpserver.New(47801, authSvc, backend, log)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Conexão vinda de IP não-loopback -> 403
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:47801/local/api/status", nil)
	req.RemoteAddr = "10.0.0.25:55555"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("RemoteAddr externo esperado 403, obteve %d", rec.Code)
	}

	// 2. DNS rebinding (Host malicioso) -> 403
	req = httptest.NewRequest(http.MethodGet, "http://evil.example:47801/local/api/status", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	req.Host = "evil.example:47801"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Host malicioso esperado 403, obteve %d", rec.Code)
	}

	// 3. CSRF (Origin externo) -> 403
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:47801/local/api/login", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	req.Header.Set("Origin", "https://attacker.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Origin externo esperado 403, obteve %d", rec.Code)
	}

	// 4. Sem cookie de sessão local -> 401
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:47801/local/api/status", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem cookie esperado 401, obteve %d", rec.Code)
	}

	// 5. Bootstrap com código válido -> 303 + cookie HttpOnly SameSite=Strict
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:47801/bootstrap?code="+srv.BootstrapCode(), nil)
	req.RemoteAddr = "127.0.0.1:55555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("bootstrap válido esperado 303, obteve %d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie de sessão inválido: %+v", cookies)
	}

	// 6. Requisição com cookie válido -> 200
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:47801/local/api/providers", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("com cookie válido esperado 200, obteve %d", rec.Code)
	}
}
