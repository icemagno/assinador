package tray

import (
	"fmt"
	"time"

	"fyne.io/systray"

	"assinador/agent/internal/keys/session"
	"assinador/agent/internal/logbuf"
)

// Config conecta os eventos do ícone na bandeja do sistema ao agente local.
type Config struct {
	OpenMain func()
	OpenLog  func()
	Status   func() session.Status
	OnQuit   func()
	Log      *logbuf.Ring
}

// Run inicia o loop da bandeja do sistema (bloqueia até Quit ser chamado).
func Run(cfg Config) {
	iconClosed := buildTrayIcon(false)
	iconOpen := buildTrayIcon(true)

	stopCh := make(chan struct{})

	onReady := func() {
		systray.SetIcon(iconClosed)
		systray.SetTooltip("Assinador Digital — Agente Local")

		if cfg.OpenMain != nil {
			systray.SetOnTapped(func() {
				cfg.OpenMain()
			})
		}

		mOpenMain := systray.AddMenuItem("Abrir página principal", "Abrir a interface do Assinador Digital no navegador")
		mOpenLog := systray.AddMenuItem("Abrir página de log", "Abrir o log em tempo real (200 linhas)")
		systray.AddSeparator()
		mStatus := systray.AddMenuItem("Aguardando login", "Estado atual da sessão")
		mStatus.Disable()
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("Encerrar", "Fechar keystore e encerrar o agente local")

		if cfg.Log != nil {
			cfg.Log.Infof("tray", "Ícone adicionado à bandeja do sistema.")
		}

		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()

			lastKeyOpen := false
			lastTitle := ""

			for {
				select {
				case <-stopCh:
					return

				case <-mOpenMain.ClickedCh:
					if cfg.OpenMain != nil {
						cfg.OpenMain()
					}

				case <-mOpenLog.ClickedCh:
					if cfg.OpenLog != nil {
						cfg.OpenLog()
					}

				case <-mQuit.ClickedCh:
					if cfg.Log != nil {
						cfg.Log.Infof("tray", "Encerramento solicitado pelo menu da bandeja.")
					}
					systray.Quit()
					return

				case <-ticker.C:
					if cfg.Status == nil {
						continue
					}
					st := cfg.Status()
					if st.KeyOpen != lastKeyOpen {
						lastKeyOpen = st.KeyOpen
						if st.KeyOpen {
							systray.SetIcon(iconOpen)
						} else {
							systray.SetIcon(iconClosed)
						}
					}

					var title string
					if !st.LoggedIn || st.User == nil {
						title = "Aguardando login"
					} else if st.KeyOpen {
						title = fmt.Sprintf("%s — Chave aberta (%d s)", st.User.FullName, st.SecondsLeft)
					} else {
						title = fmt.Sprintf("%s — Chave fechada", st.User.FullName)
					}
					if title != lastTitle {
						lastTitle = title
						mStatus.SetTitle(title)
						systray.SetTooltip("Assinador Digital — " + title)
					}
				}
			}
		}()
	}

	onExit := func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
		if cfg.OnQuit != nil {
			cfg.OnQuit()
		}
	}

	systray.Run(onReady, onExit)
}

// Quit solicita o encerramento limpo da bandeja (pode ser chamado por sinal do SO).
func Quit() {
	systray.Quit()
}
