package pkcs11

import (
	"errors"
	"fmt"
)

// cryptoki é o subconjunto da API PKCS#11 (Cryptoki v2.x) usado pelo agente.
// A implementação nativa fica em cryptoki_windows.go; testes usam um token simulado.
// Os handles e ids são CK_ULONG, que no Windows têm 32 bits.
type cryptoki interface {
	Initialize() error
	Finalize() error
	Slots(tokenPresent bool) ([]uint32, error)
	TokenInfo(slot uint32) (tokenInfo, error)
	OpenSession(slot uint32) (uint32, error)
	CloseSession(session uint32) error
	Login(session uint32, pin []byte) error
	Logout(session uint32) error
	FindObjects(session uint32, class uint32) ([]uint32, error)
	Attribute(session, object, attr uint32) ([]byte, error)
	Sign(session, key, mechanism uint32, data []byte) ([]byte, error)
}

type tokenInfo struct {
	Label        string
	Manufacturer string
	Model        string
	Serial       string
	Flags        uint32
}

// openLibrary carrega a biblioteca PKCS#11 do fabricante. Plataformas sem suporte
// devolvem errUnsupported.
var openLibrary func(path string) (cryptoki, error) = openNative

var errUnsupported = errors.New("token USB (PKCS#11) ainda não suportado neste sistema operacional")

// Constantes PKCS#11 usadas.
const (
	ckoCertificate = 0x1
	ckoPrivateKey  = 0x3

	ckaClass = 0x0
	ckaLabel = 0x3
	ckaValue = 0x11
	ckaID    = 0x102

	ckmRSAPKCS = 0x1
	ckmECDSA   = 0x1041

	ckuUser = 1

	ckfLoginRequired          = 0x4
	ckfProtectedAuthPath      = 0x100
	ckfTokenInitialized       = 0x400
	ckfUserPINCountLow        = 0x10000
	ckfUserPINFinalTry        = 0x20000
	ckfUserPINLocked          = 0x40000
	ckrOK                     = 0x0
	ckrFunctionCanceled       = 0x50
	ckrDeviceError            = 0x30
	ckrDeviceRemoved          = 0x32
	ckrPINIncorrect           = 0xA0
	ckrPINInvalid             = 0xA1
	ckrPINLenRange            = 0xA2
	ckrPINExpired             = 0xA3
	ckrPINLocked              = 0xA4
	ckrSessionClosed          = 0xB0
	ckrSessionHandleInvalid   = 0xB3
	ckrTokenNotPresent        = 0xE0
	ckrTokenNotRecognized     = 0xE1
	ckrUserAlreadyLoggedIn    = 0x100
	ckrUserNotLoggedIn        = 0x101
	ckrBufferTooSmall         = 0x150
	ckrCryptokiAlreadyInit    = 0x191
	ckrCryptokiNotInitialized = 0x190
)

// ckError é um código de retorno CK_RV diferente de CKR_OK.
type ckError uint32

func (e ckError) Error() string {
	switch uint32(e) {
	case ckrPINIncorrect:
		return "PKCS#11: PIN incorreto (CKR_PIN_INCORRECT)"
	case ckrPINLocked:
		return "PKCS#11: PIN bloqueado (CKR_PIN_LOCKED)"
	case ckrTokenNotPresent:
		return "PKCS#11: token ausente (CKR_TOKEN_NOT_PRESENT)"
	case ckrDeviceRemoved:
		return "PKCS#11: token removido (CKR_DEVICE_REMOVED)"
	}
	return fmt.Sprintf("PKCS#11: erro CK_RV 0x%X", uint32(e))
}

func rv(code uint32) error {
	if code == ckrOK {
		return nil
	}
	return ckError(code)
}

func isCK(err error, codes ...uint32) bool {
	var ce ckError
	if !errors.As(err, &ce) {
		return false
	}
	for _, c := range codes {
		if uint32(ce) == c {
			return true
		}
	}
	return false
}
