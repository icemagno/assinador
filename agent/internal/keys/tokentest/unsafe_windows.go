//go:build windows

package tokentest

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func unsafeSlice(c *windows.CertContext) []byte { return unsafe.Slice(c.EncodedCert, c.Length) }
