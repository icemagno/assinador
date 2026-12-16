//go:build !windows

package dialogs

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/ncruces/zenity"

	"assinador/agent/internal/keys"
)

// Native exibe janelas nativas do sistema operacional (zenity/kdialog/qarma no Linux)
// de forma serializada para evitar diálogos sobrepostos.
type Native struct {
	mu sync.Mutex
}

func NewNative() *Native {
	return &Native{}
}

func (n *Native) SelectKeystoreFile(ctx context.Context) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	path, err := zenity.SelectFile(
		zenity.Context(ctx),
		zenity.Title("Assinador Digital — Selecionar Keystore (PKCS#12)"),
		zenity.FileFilter{
			Name:     "Certificado Digital PKCS#12 (*.p12, *.pfx)",
			Patterns: []string{"*.p12", "*.pfx"},
			CaseFold: true,
		},
	)
	if err != nil {
		if errors.Is(err, zenity.ErrCanceled) {
			return "", keys.ErrDialogCanceled
		}
		return "", fmt.Errorf("erro ao abrir seletor de arquivo: %w", err)
	}
	return path, nil
}

func (n *Native) PromptPIN(ctx context.Context, keystoreLabel, reason string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	text := fmt.Sprintf("Keystore: %s\nMotivo: %s\n\nDigite a senha (PIN) do certificado digital:", keystoreLabel, reason)
	pwd, err := zenity.Entry(
		text,
		zenity.Context(ctx),
		zenity.Title("Assinador Digital — Senha do Certificado"),
		zenity.HideText(),
		zenity.OKLabel("Confirmar"),
		zenity.CancelLabel("Cancelar"),
	)
	if err != nil {
		if errors.Is(err, zenity.ErrCanceled) {
			return nil, keys.ErrDialogCanceled
		}
		return nil, fmt.Errorf("erro ao exibir janela de senha: %w", err)
	}
	return []byte(pwd), nil
}

func (n *Native) ConfirmAction(ctx context.Context, title, message string) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	err := zenity.Question(
		message,
		zenity.Context(ctx),
		zenity.Title(title),
		zenity.OKLabel("Confirmar"),
		zenity.CancelLabel("Cancelar"),
		zenity.QuestionIcon,
	)
	if err != nil {
		if errors.Is(err, zenity.ErrCanceled) {
			return false, nil
		}
		return false, fmt.Errorf("erro ao exibir janela de confirmação: %w", err)
	}
	return true, nil
}

// ShowError exibe um alerta nativo em erros de inicialização.
// Foreground executa fn; fora do Windows não há janela a trazer para frente.
func (n *Native) Foreground(fn func()) { fn() }

func ShowError(title, message string) {
	_ = zenity.Error(message, zenity.Title(title))
}
