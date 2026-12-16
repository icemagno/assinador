//go:build !windows

package pkcs11

// Linux/macOS: o agente é compilado sem cgo; o suporte a token entra quando a carga
// dinâmica da biblioteca (.so) for implementada.
func openNative(string) (cryptoki, error) { return nil, errUnsupported }
