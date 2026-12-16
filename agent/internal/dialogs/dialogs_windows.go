//go:build windows

package dialogs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ncruces/zenity"
	"golang.org/x/sys/windows"

	"assinador/agent/internal/keys"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW        = user32.NewProc("RegisterClassExW")
	procUnregisterClassW        = user32.NewProc("UnregisterClassW")
	procCreateWindowExW         = user32.NewProc("CreateWindowExW")
	procDestroyWindow           = user32.NewProc("DestroyWindow")
	procDefWindowProcW          = user32.NewProc("DefWindowProcW")
	procShowWindow              = user32.NewProc("ShowWindow")
	procUpdateWindow            = user32.NewProc("UpdateWindow")
	procSetWindowPos            = user32.NewProc("SetWindowPos")
	procGetForegroundWindow     = user32.NewProc("GetForegroundWindow")
	procSetForegroundWindow     = user32.NewProc("SetForegroundWindow")
	procBringWindowToTop        = user32.NewProc("BringWindowToTop")
	procSetActiveWindow         = user32.NewProc("SetActiveWindow")
	procSetFocus                = user32.NewProc("SetFocus")
	procGetWindowThreadProcess  = user32.NewProc("GetWindowThreadProcessId")
	procEnumWindows             = user32.NewProc("EnumWindows")
	procIsWindowVisible         = user32.NewProc("IsWindowVisible")
	procAttachThreadInput       = user32.NewProc("AttachThreadInput")
	procGetMessageW             = user32.NewProc("GetMessageW")
	procIsDialogMessageW        = user32.NewProc("IsDialogMessageW")
	procTranslateMessage        = user32.NewProc("TranslateMessage")
	procDispatchMessageW        = user32.NewProc("DispatchMessageW")
	procPostQuitMessage         = user32.NewProc("PostQuitMessage")
	procPostMessageW            = user32.NewProc("PostMessageW")
	procSendMessageW            = user32.NewProc("SendMessageW")
	procMessageBoxW             = user32.NewProc("MessageBoxW")
	procGetWindowTextLengthW    = user32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW          = user32.NewProc("GetWindowTextW")
	procGetSystemMetrics        = user32.NewProc("GetSystemMetrics")
	procLoadCursorW             = user32.NewProc("LoadCursorW")
	procSystemParametersInfoW   = user32.NewProc("SystemParametersInfoW")
	procGetDpiForWindow         = user32.NewProc("GetDpiForWindow")
	procSetThreadDpiAwareness   = user32.NewProc("SetThreadDpiAwarenessContext")
	procGetModuleHandleW        = kernel32.NewProc("GetModuleHandleW")
	procGetCurrentThreadId      = kernel32.NewProc("GetCurrentThreadId")
	procGetConsoleWindow        = kernel32.NewProc("GetConsoleWindow")
	procCreateFontIndirectW     = gdi32.NewProc("CreateFontIndirectW")
	procDeleteObject            = gdi32.NewProc("DeleteObject")
)

const (
	wsPopup           = 0x80000000
	wsChild           = 0x40000000
	wsVisible         = 0x10000000
	wsCaption         = 0x00C00000
	wsSysMenu         = 0x00080000
	wsTabStop         = 0x00010000
	wsGroup           = 0x00020000
	wsExTopmost       = 0x00000008
	wsExControlParent = 0x00010000
	wsExWindowEdge    = 0x00000100
	wsExDlgModalFrame = 0x00000001
	wsExClientEdge    = 0x00000200
	wsExToolWindow    = 0x00000080

	esPassword    = 0x0020
	esAutoHScroll = 0x0080
	ssLeft        = 0x0000
	ssNoPrefix    = 0x0080
	bsDefPushBtn  = 0x0001

	wmDestroy = 0x0002
	wmClose   = 0x0010
	wmSetFont = 0x0030
	wmCommand = 0x0111

	idOK     = 1
	idCancel = 2
	idYes    = 6

	mbOK            = 0x00000000
	mbYesNo         = 0x00000004
	mbIconError     = 0x00000010
	mbIconQuestion  = 0x00000020
	mbSetForeground = 0x00010000
	mbTopmost       = 0x00040000

	swShowNormal  = 1
	swpNoSize     = 0x0001
	swpNoMove     = 0x0002
	swpShowWindow = 0x0040
	hwndTopmost   = ^uintptr(0) // HWND(-1)

	smCXScreen = 0
	smCYScreen = 1
	idcArrow   = 32512
	colorBtnFace = 15

	spiGetNonClientMetrics = 0x0029
	dpiAwarenessPerMonV2   = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type winPoint struct {
	X, Y int32
}

type winMsg struct {
	Hwnd    windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type logFontW struct {
	Height         int32
	Width          int32
	Escapement     int32
	Orientation    int32
	Weight         int32
	Italic         byte
	Underline      byte
	StrikeOut      byte
	CharSet        byte
	OutPrecision   byte
	ClipPrecision  byte
	Quality        byte
	PitchAndFamily byte
	FaceName       [32]uint16
}

type nonClientMetricsW struct {
	Size             uint32
	BorderWidth      int32
	ScrollWidth      int32
	ScrollHeight     int32
	CaptionWidth     int32
	CaptionHeight    int32
	CaptionFont      logFontW
	SmCaptionWidth   int32
	SmCaptionHeight  int32
	SmCaptionFont    logFontW
	MenuWidth        int32
	MenuHeight       int32
	MenuFont         logFontW
	StatusFont       logFontW
	MessageFont      logFontW
	PaddedBorderWidth int32
}

// Native exibe janelas nativas Win32 sempre em primeiro plano (WS_EX_TOPMOST + foco ativo)
// de forma serializada.
type Native struct {
	mu sync.Mutex
}

func NewNative() *Native {
	return &Native{}
}

// SelectKeystoreFile abre o seletor nativo de arquivo do Windows (IFileOpenDialog)
// e traz a janela do diálogo para frente assim que o sistema a exibe.
func (n *Native) SelectKeystoreFile(ctx context.Context) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	stopRaise := make(chan struct{})
	go raiseOwnVisibleWindow(stopRaise)
	defer close(stopRaise)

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

// Foreground executa fn (que abre janela nativa de terceiros: seletor de certificado do
// Windows, PIN do fabricante) trazendo essa janela para frente do navegador.
func (n *Native) Foreground(fn func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	stopRaise := make(chan struct{})
	go raiseOwnVisibleWindow(stopRaise)
	defer close(stopRaise)
	fn()
}

// ConfirmAction exibe uma caixa de confirmação nativa Win32 sempre em primeiro plano
// (MB_TOPMOST | MB_SETFOREGROUND) para confirmar a titularidade dentro da janela de 60 s.
func (n *Native) ConfirmAction(ctx context.Context, title, message string) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if ctx.Err() != nil {
		return false, ctx.Err()
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(mustUTF16Ptr(message))),
		uintptr(unsafe.Pointer(mustUTF16Ptr(title))),
		mbYesNo|mbIconQuestion|mbTopmost|mbSetForeground,
	)
	return ret == idYes, nil
}

// ShowError exibe um alerta nativo em primeiro plano (usado em erros de inicialização quando sem console).
func ShowError(title, message string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(mustUTF16Ptr(message))),
		uintptr(unsafe.Pointer(mustUTF16Ptr(title))),
		mbOK|mbIconError|mbTopmost|mbSetForeground,
	)
}

// estado ativo do diálogo PIN (protegido por Native.mu — apenas 1 diálogo aberto por vez).
type pinDialogState struct {
	hwnd    windows.HWND
	editCtl windows.HWND
	pin     []byte
	err     error
}

var (
	activePinDlg *pinDialogState
	pinWndProcCB = syscall.NewCallback(pinDialogProc)
)

// PromptPIN abre uma janela Win32 nativa de senha com WS_EX_TOPMOST e foco imediato
// no campo de senha, trazendo-a à frente do navegador.
func (n *Native) PromptPIN(ctx context.Context, keystoreLabel, reason string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if procSetThreadDpiAwareness.Find() == nil {
		prevDPI, _, _ := procSetThreadDpiAwareness.Call(dpiAwarenessPerMonV2)
		if prevDPI != 0 {
			defer procSetThreadDpiAwareness.Call(prevDPI)
		}
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	className := mustUTF16Ptr("AssinadorPinDialogClass")
	wc := wndClassExW{
		Size:       uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:    pinWndProcCB,
		Instance:   windows.Handle(hInst),
		Cursor:     windows.Handle(cursor),
		Background: windows.Handle(colorBtnFace + 1),
		ClassName:  className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	defer procUnregisterClassW.Call(uintptr(unsafe.Pointer(className)), hInst)

	state := &pinDialogState{}
	activePinDlg = state
	defer func() { activePinDlg = nil }()

	// Cria a janela inicialmente oculta para calcular DPI e centralizar antes de exibir.
	titlePtr := mustUTF16Ptr("Assinador Digital — Senha do Certificado")
	hwndRaw, _, err := procCreateWindowExW.Call(
		wsExTopmost|wsExControlParent|wsExWindowEdge|wsExDlgModalFrame,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsPopup|wsCaption|wsSysMenu,
		0, 0, 460, 225,
		0, 0, hInst, 0,
	)
	if hwndRaw == 0 {
		return nil, fmt.Errorf("falha ao criar janela de senha: %w", err)
	}
	state.hwnd = windows.HWND(hwndRaw)

	dpi := 96
	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwndRaw); d > 0 {
			dpi = int(d)
		}
	}
	scale := func(px int) int { return (px * dpi) / 96 }

	winW := scale(460)
	winH := scale(225)
	screenW, _, _ := procGetSystemMetrics.Call(smCXScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCYScreen)
	posX := (int(screenW) - winW) / 2
	posY := (int(screenH) - winH) / 2
	if posX < 0 {
		posX = 0
	}
	if posY < 0 {
		posY = 0
	}
	procSetWindowPos.Call(hwndRaw, hwndTopmost, uintptr(posX), uintptr(posY), uintptr(winW), uintptr(winH), 0)

	font := createMessageFont(dpi)
	if font != 0 {
		defer procDeleteObject.Call(font)
	}

	promptText := fmt.Sprintf("Keystore: %s\r\nMotivo: %s\r\n\r\nDigite a senha (PIN) do certificado digital:", keystoreLabel, reason)
	staticCls := mustUTF16Ptr("STATIC")
	editCls := mustUTF16Ptr("EDIT")
	btnCls := mustUTF16Ptr("BUTTON")

	lblHwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(staticCls)),
		uintptr(unsafe.Pointer(mustUTF16Ptr(promptText))),
		wsChild|wsVisible|wsGroup|ssLeft|ssNoPrefix,
		uintptr(scale(18)), uintptr(scale(14)), uintptr(scale(410)), uintptr(scale(78)),
		hwndRaw, 0, hInst, 0,
	)

	editHwnd, _, _ := procCreateWindowExW.Call(
		wsExClientEdge,
		uintptr(unsafe.Pointer(editCls)),
		uintptr(unsafe.Pointer(mustUTF16Ptr(""))),
		wsChild|wsVisible|wsTabStop|esPassword|esAutoHScroll,
		uintptr(scale(18)), uintptr(scale(98)), uintptr(scale(410)), uintptr(scale(26)),
		hwndRaw, 100, hInst, 0,
	)
	state.editCtl = windows.HWND(editHwnd)

	okHwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(btnCls)),
		uintptr(unsafe.Pointer(mustUTF16Ptr("Confirmar"))),
		wsChild|wsVisible|wsTabStop|bsDefPushBtn,
		uintptr(scale(232)), uintptr(scale(140)), uintptr(scale(94)), uintptr(scale(28)),
		hwndRaw, idOK, hInst, 0,
	)

	cancelHwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(btnCls)),
		uintptr(unsafe.Pointer(mustUTF16Ptr("Cancelar"))),
		wsChild|wsVisible|wsTabStop,
		uintptr(scale(334)), uintptr(scale(140)), uintptr(scale(94)), uintptr(scale(28)),
		hwndRaw, idCancel, hInst, 0,
	)

	if font != 0 {
		for _, ctl := range []uintptr{lblHwnd, editHwnd, okHwnd, cancelHwnd} {
			procSendMessageW.Call(ctl, wmSetFont, font, 1)
		}
	}

	// Exibe a janela e força ativação em primeiro plano com foco no campo de senha.
	procShowWindow.Call(hwndRaw, swShowNormal)
	procUpdateWindow.Call(hwndRaw)
	forceForeground(state.hwnd)
	procSetFocus.Call(editHwnd)

	// Cancela a janela se o contexto expirar ou for cancelado.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			procPostMessageW.Call(hwndRaw, wmClose, 0, 0)
		case <-done:
		}
	}()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		handled, _, _ := procIsDialogMessageW.Call(hwndRaw, uintptr(unsafe.Pointer(&msg)))
		if handled == 0 {
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}

	if ctx.Err() != nil {
		clear(state.pin)
		return nil, ctx.Err()
	}
	if state.err != nil {
		clear(state.pin)
		return nil, state.err
	}
	return state.pin, nil
}

func pinDialogProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCommand:
		cmdID := uint16(wparam & 0xffff)
		switch cmdID {
		case idOK:
			if activePinDlg != nil {
				activePinDlg.pin = readEditTextBytes(activePinDlg.editCtl)
			}
			procDestroyWindow.Call(hwnd)
			return 0
		case idCancel:
			if activePinDlg != nil {
				activePinDlg.err = keys.ErrDialogCanceled
			}
			procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmClose:
		if activePinDlg != nil && activePinDlg.err == nil && activePinDlg.pin == nil {
			activePinDlg.err = keys.ErrDialogCanceled
		}
		procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wparam, lparam)
	return ret
}

func readEditTextBytes(editHwnd windows.HWND) []byte {
	n, _, _ := procGetWindowTextLengthW.Call(uintptr(editHwnd))
	if n == 0 {
		return []byte{}
	}
	buf := make([]uint16, n+1)
	defer clear(buf)
	copied, _, _ := procGetWindowTextW.Call(uintptr(editHwnd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runes := utf16.Decode(buf[:copied])
	out := []byte(string(runes))
	clear(runes)
	return out
}

// forceForeground garante que a janela do agente venha para frente mesmo quando
// o foco anterior pertencia ao navegador (contorna o Foreground Lock do Windows
// de forma padronizada via AttachThreadInput + WS_EX_TOPMOST).
func forceForeground(hwnd windows.HWND) {
	procSetWindowPos.Call(uintptr(hwnd), hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpShowWindow)

	fg, _, _ := procGetForegroundWindow.Call()
	curTID, _, _ := procGetCurrentThreadId.Call()
	var fgTID uintptr
	if fg != 0 {
		fgTID, _, _ = procGetWindowThreadProcess.Call(fg, 0)
	}

	attached := false
	if fgTID != 0 && fgTID != curTID {
		r, _, _ := procAttachThreadInput.Call(curTID, fgTID, 1)
		attached = r != 0
	}

	procBringWindowToTop.Call(uintptr(hwnd))
	procSetForegroundWindow.Call(uintptr(hwnd))
	procSetActiveWindow.Call(uintptr(hwnd))

	if attached {
		procAttachThreadInput.Call(curTID, fgTID, 0)
	}
}

// raiseOwnVisibleWindow aguarda o diálogo nativo do Windows aparecer (pertencente a este PID)
// e o coloca em primeiro plano uma vez, sem interferir na thread COM do IFileOpenDialog.
func raiseOwnVisibleWindow(stop <-chan struct{}) {
	myPID := uint32(os.Getpid())
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(3 * time.Second)

	for {
		select {
		case <-stop:
			return
		case <-deadline:
			return
		case <-ticker.C:
			if hwnd := findVisibleDialogForPID(myPID); hwnd != 0 {
				forceForeground(hwnd)
				return
			}
		}
	}
}

type enumDialogQuery struct {
	targetPID  uint32
	consoleWnd uintptr
	found      windows.HWND
}

var enumDialogCB = syscall.NewCallback(func(hwnd uintptr, q *enumDialogQuery) uintptr {
	if hwnd == q.consoleWnd {
		return 1
	}
	vis, _, _ := procIsWindowVisible.Call(hwnd)
	if vis == 0 {
		return 1
	}
	var pid uint32
	procGetWindowThreadProcess.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == q.targetPID {
		q.found = windows.HWND(hwnd)
		return 0
	}
	return 1
})

func findVisibleDialogForPID(targetPID uint32) windows.HWND {
	consoleWnd, _, _ := procGetConsoleWindow.Call()
	q := enumDialogQuery{
		targetPID:  targetPID,
		consoleWnd: consoleWnd,
	}
	procEnumWindows.Call(enumDialogCB, uintptr(unsafe.Pointer(&q)))
	return q.found
}

func createMessageFont(dpi int) uintptr {
	var ncm nonClientMetricsW
	ncm.Size = uint32(unsafe.Sizeof(ncm))
	ok, _, _ := procSystemParametersInfoW.Call(spiGetNonClientMetrics, uintptr(ncm.Size), uintptr(unsafe.Pointer(&ncm)), 0)
	if ok == 0 {
		return 0
	}
	// Ajusta a altura da fonte ao DPI atual da janela (SystemParametersInfo retorna para DPI do sistema).
	if ncm.MessageFont.Height == 0 {
		ncm.MessageFont.Height = int32(-(12 * dpi) / 96)
	}
	font, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&ncm.MessageFont)))
	return font
}

func mustUTF16Ptr(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		panic(err)
	}
	return p
}
