package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"assinador/agent/internal/auth"
	"assinador/agent/internal/dialogs"
	"assinador/agent/internal/httpserver"
	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/pkcs12"
	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
	"assinador/agent/internal/workspace"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:47801", "Endereço loopback para o servidor HTTP local (apenas 127.0.0.1 ou ::1)")
	ttl := flag.Duration("ttl", session.DefaultTTL, "Tempo máximo que o keystore permanece aberto sem uso")
	openBrowser := flag.Bool("open", true, "Abrir automaticamente o navegador na tela de login")
	flag.Parse()

	log := logbuf.New(logbuf.DefaultCapacity, os.Stdout)

	if err := httpserver.ValidateLoopbackAddr(*addr); err != nil {
		log.Errorf("agent", "Configuração rejeitada: %v", err)
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Errorf("agent", "Falha ao abrir porta local %s: %v", *addr, err)
		os.Exit(1)
	}
	tcpAddr := listener.Addr().(*net.TCPAddr)

	dlg := dialogs.NewNative()

	registry := keys.NewRegistry()
	registry.Register(pkcs12.New(dlg.SelectKeystoreFile))

	sessMgr := session.NewManager(*ttl, session.WithOnAutoLock(func(id keys.Identity) {
		log.Infof("session", "Tempo limite (%s) atingido: keystore fechado automaticamente para %s (usuário continua logado).", *ttl, id.FullName)
	}))

	authSvc := auth.NewService(registry, sessMgr, dlg, log)
	repo := workspace.NewMemoryRepository()

	srv, err := httpserver.New(tcpAddr.Port, authSvc, repo, log)
	if err != nil {
		log.Errorf("agent", "Falha ao inicializar servidor HTTP: %v", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	loginURL := fmt.Sprintf("http://127.0.0.1:%d/bootstrap?code=%s", tcpAddr.Port, srv.BootstrapCode())
	logURL := fmt.Sprintf("http://127.0.0.1:%d/bootstrap?code=%s&next=/log", tcpAddr.Port, srv.BootstrapCode())

	log.Infof("agent", "Agente local iniciado em 127.0.0.1:%d (somente localhost, TTL da chave=%s).", tcpAddr.Port, *ttl)
	// Exibe as URLs com código de sessão apenas no terminal (nunca grava segredo no buffer de log).
	fmt.Printf("\n  Página principal:   %s\n  Log em tempo real:  %s\n\n", loginURL, logURL)

	if *openBrowser {
		if err := openURLInBrowser(loginURL); err != nil {
			log.Warnf("agent", "Não foi possível abrir o navegador automaticamente (%v). Copie o link acima.", err)
		}
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Infof("agent", "Sinal recebido (%s); encerrando agente e fechando keystore...", sig)
	case err := <-errCh:
		if err != nil {
			log.Errorf("agent", "Erro no servidor HTTP: %v", err)
		}
	}

	sessMgr.Logout()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	log.Infof("agent", "Agente encerrado.")
}

func openURLInBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "linux":
		return exec.Command("xdg-open", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return fmt.Errorf("SO não suportado: %s", runtime.GOOS)
	}
}
