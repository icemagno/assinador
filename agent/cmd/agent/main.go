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
	"sync"
	"syscall"
	"time"

	"assinador/agent/internal/auth"
	"assinador/agent/internal/config"
	"assinador/agent/internal/dialogs"
	"assinador/agent/internal/httpserver"
	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/pkcs11"
	"assinador/agent/internal/keys/pkcs12"
	"assinador/agent/internal/keys/winstore"
	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
	"assinador/agent/internal/serverapi"
	"assinador/agent/internal/tray"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:47801", "Endereço loopback para o servidor HTTP local (apenas 127.0.0.1 ou ::1)")
	ttl := flag.Duration("ttl", session.DefaultTTL, "Tempo máximo que o keystore permanece aberto sem uso")
	openBrowser := flag.Bool("open", true, "Abrir automaticamente o navegador na inicialização")
	configPath := flag.String("config", "", "Caminho para o arquivo config.yaml (padrão: ./config.yaml)")
	flag.Parse()

	log := logbuf.New(logbuf.DefaultCapacity, nil)

	cfg, loadedConfigPath, err := config.Load(*configPath)
	if err != nil {
		dialogs.ShowError("Assinador Digital — Erro no config.yaml", err.Error())
		os.Exit(1)
	}
	if loadedConfigPath != "" {
		log.Infof("config", "Configuração carregada de %s — backend: %s", loadedConfigPath, cfg.Server.BaseURL())
	} else {
		log.Warnf("config", "config.yaml não encontrado; usando backend padrão: %s", cfg.Server.BaseURL())
	}

	if err := httpserver.ValidateLoopbackAddr(*addr); err != nil {
		dialogs.ShowError("Assinador Digital — Erro de configuração", err.Error())
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		dialogs.ShowError(
			"Assinador Digital",
			fmt.Sprintf("Não foi possível iniciar em %s.\n\nSe o Assinador Digital já estiver aberto, use o ícone na bandeja do sistema.\n\nDetalhes: %v", *addr, err),
		)
		os.Exit(1)
	}
	tcpAddr := listener.Addr().(*net.TCPAddr)

	dlg := dialogs.NewNative()

	registry := keys.NewRegistry()
	registry.Register(pkcs12.New(dlg.SelectKeystoreFile))
	registry.Register(pkcs11.New(append(cfg.Token.Libraries, pkcs11.DefaultLibraries()...)))
	registry.Register(winstore.New(dlg.Foreground))

	sessMgr := session.NewManager(*ttl, session.WithOnAutoLock(func(id keys.Identity) {
		log.Infof("session", "Tempo limite (%s) atingido: keystore fechado automaticamente para %s (usuário continua logado).", *ttl, id.FullName)
	}))

	backendClient := serverapi.NewClient(cfg.Server.BaseURL(), log)
	authSvc := auth.NewService(registry, sessMgr, dlg, backendClient, log)

	srv, err := httpserver.New(tcpAddr.Port, authSvc, backendClient, log)
	if err != nil {
		_ = listener.Close()
		dialogs.ShowError("Assinador Digital — Erro interno", err.Error())
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	loginURL := fmt.Sprintf("http://127.0.0.1:%d/bootstrap?code=%s", tcpAddr.Port, srv.BootstrapCode())
	logURL := fmt.Sprintf("http://127.0.0.1:%d/bootstrap?code=%s&next=/log", tcpAddr.Port, srv.BootstrapCode())

	log.Infof("agent", "Agente local iniciado em 127.0.0.1:%d (somente localhost, TTL da chave=%s).", tcpAddr.Port, *ttl)

	openMain := func() {
		if err := openURLInBrowser(loginURL); err != nil {
			log.Warnf("agent", "Não foi possível abrir a página principal no navegador: %v", err)
		}
	}
	openLog := func() {
		if err := openURLInBrowser(logURL); err != nil {
			log.Warnf("agent", "Não foi possível abrir a página de log no navegador: %v", err)
		}
	}

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			log.Infof("agent", "Encerrando agente local e fechando keystore...")
			sessMgr.Logout()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(ctx)
			log.Infof("agent", "Agente encerrado.")
		})
	}

	go func() {
		if err := httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Errorf("agent", "Erro no servidor HTTP: %v", err)
			tray.Quit()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Infof("agent", "Sinal recebido (%s); encerrando agente...", sig)
		tray.Quit()
	}()

	if *openBrowser {
		openMain()
	}

	// Executa o loop da bandeja na goroutine principal (exigência do loop gráfico do SO).
	tray.Run(tray.Config{
		OpenMain: openMain,
		OpenLog:  openLog,
		Status:   authSvc.Status,
		OnQuit:   shutdown,
		Log:      log,
	})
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
