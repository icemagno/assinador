//go:build windows

package pkcs11

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Implementação nativa: chama as funções C_* exportadas pela DLL do fabricante, sem cgo.
// No Windows, Cryptoki usa empacotamento de 1 byte e CK_ULONG de 32 bits; todos os
// buffers passados à DLL ficam em memória LocalAlloc (fora do heap do Go).

var procNames = []string{
	"C_Initialize", "C_Finalize", "C_GetSlotList", "C_GetTokenInfo",
	"C_OpenSession", "C_CloseSession", "C_Login", "C_Logout",
	"C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal",
	"C_GetAttributeValue", "C_SignInit", "C_Sign",
}

const ptrSize = int(unsafe.Sizeof(uintptr(0)))

// Tamanho de CK_ATTRIBUTE/CK_MECHANISM empacotados: ulong(4) + ponteiro + ulong(4).
var attrSize = 4 + ptrSize + 4

type native struct {
	procs map[string]*windows.LazyProc
}

func openNative(path string) (cryptoki, error) {
	dll := windows.NewLazyDLL(path)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("não foi possível carregar %s: %w", path, err)
	}
	n := &native{procs: make(map[string]*windows.LazyProc, len(procNames))}
	for _, name := range procNames {
		p := dll.NewProc(name)
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("%s não exporta %s: %w", path, name, err)
		}
		n.procs[name] = p
	}
	return n, nil
}

func (n *native) call(name string, args ...uintptr) error {
	r, _, _ := n.procs[name].Call(args...)
	return rv(uint32(r))
}

// cbuf é um bloco de memória nativa (LocalAlloc, zerado).
type cbuf struct {
	p uintptr
	n int
}

func alloc(n int) cbuf {
	if n < 1 {
		n = 1
	}
	p, err := windows.LocalAlloc(windows.LPTR, uint32(n))
	if err != nil || p == 0 {
		panic(fmt.Sprintf("LocalAlloc(%d) falhou: %v", n, err))
	}
	return cbuf{p: p, n: n}
}

func (b cbuf) bytes() []byte {
	return unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&b.p))), b.n)
}

func (b cbuf) free() {
	clear(b.bytes()) // pode ter guardado o PIN
	_, _ = windows.LocalFree(windows.Handle(b.p))
}

func (b cbuf) u32(off int) uint32       { return binary.LittleEndian.Uint32(b.bytes()[off:]) }
func (b cbuf) putU32(off int, v uint32) { binary.LittleEndian.PutUint32(b.bytes()[off:], v) }
func (b cbuf) putPtr(off int, v uintptr) {
	if ptrSize == 8 {
		binary.LittleEndian.PutUint64(b.bytes()[off:], uint64(v))
	} else {
		binary.LittleEndian.PutUint32(b.bytes()[off:], uint32(v))
	}
}

func (n *native) Initialize() error {
	err := n.call("C_Initialize", 0)
	if isCK(err, ckrCryptokiAlreadyInit) {
		return nil
	}
	return err
}

func (n *native) Finalize() error { return n.call("C_Finalize", 0) }

func (n *native) Slots(tokenPresent bool) ([]uint32, error) {
	present := uintptr(0)
	if tokenPresent {
		present = 1
	}
	cnt := alloc(4)
	defer cnt.free()
	if err := n.call("C_GetSlotList", present, 0, cnt.p); err != nil {
		return nil, err
	}
	count := int(cnt.u32(0))
	if count == 0 {
		return nil, nil
	}
	list := alloc(4 * count)
	defer list.free()
	if err := n.call("C_GetSlotList", present, list.p, cnt.p); err != nil {
		return nil, err
	}
	count = min(count, int(cnt.u32(0)))
	out := make([]uint32, count)
	for i := range out {
		out[i] = list.u32(4 * i)
	}
	return out, nil
}

func (n *native) TokenInfo(slot uint32) (tokenInfo, error) {
	// CK_TOKEN_INFO: label[32] manufacturerID[32] model[16] serialNumber[16] flags ...
	b := alloc(512)
	defer b.free()
	if err := n.call("C_GetTokenInfo", uintptr(slot), b.p); err != nil {
		return tokenInfo{}, err
	}
	raw := b.bytes()
	text := func(from, to int) string { return strings.TrimRight(string(raw[from:to]), " \x00") }
	return tokenInfo{
		Label:        text(0, 32),
		Manufacturer: text(32, 64),
		Model:        text(64, 80),
		Serial:       text(80, 96),
		Flags:        b.u32(96),
	}, nil
}

func (n *native) OpenSession(slot uint32) (uint32, error) {
	const ckfSerialSession = 0x4
	out := alloc(4)
	defer out.free()
	if err := n.call("C_OpenSession", uintptr(slot), ckfSerialSession, 0, 0, out.p); err != nil {
		return 0, err
	}
	return out.u32(0), nil
}

func (n *native) CloseSession(session uint32) error {
	return n.call("C_CloseSession", uintptr(session))
}

func (n *native) Login(session uint32, pin []byte) error {
	if pin == nil {
		// Leitora com teclado próprio (caminho de autenticação protegido).
		return n.call("C_Login", uintptr(session), ckuUser, 0, 0)
	}
	buf := alloc(len(pin))
	defer buf.free()
	copy(buf.bytes(), pin)
	return n.call("C_Login", uintptr(session), ckuUser, buf.p, uintptr(len(pin)))
}

func (n *native) Logout(session uint32) error {
	return n.call("C_Logout", uintptr(session))
}

func (n *native) FindObjects(session uint32, class uint32) ([]uint32, error) {
	val := alloc(4)
	defer val.free()
	val.putU32(0, class)
	tpl := alloc(attrSize)
	defer tpl.free()
	tpl.putU32(0, ckaClass)
	tpl.putPtr(4, val.p)
	tpl.putU32(4+ptrSize, 4)

	if err := n.call("C_FindObjectsInit", uintptr(session), tpl.p, 1); err != nil {
		return nil, err
	}
	defer n.call("C_FindObjectsFinal", uintptr(session))

	const batch = 32
	objs := alloc(4 * batch)
	defer objs.free()
	cnt := alloc(4)
	defer cnt.free()
	var out []uint32
	for len(out) < 1024 {
		if err := n.call("C_FindObjects", uintptr(session), objs.p, batch, cnt.p); err != nil {
			return nil, err
		}
		got := int(cnt.u32(0))
		for i := 0; i < got && i < batch; i++ {
			out = append(out, objs.u32(4*i))
		}
		if got < batch {
			break
		}
	}
	return out, nil
}

func (n *native) Attribute(session, object, attr uint32) ([]byte, error) {
	tpl := alloc(attrSize)
	defer tpl.free()
	tpl.putU32(0, attr)
	if err := n.call("C_GetAttributeValue", uintptr(session), uintptr(object), tpl.p, 1); err != nil {
		return nil, err
	}
	size := tpl.u32(4 + ptrSize)
	if size == 0xFFFFFFFF { // CK_UNAVAILABLE_INFORMATION
		return nil, fmt.Errorf("atributo 0x%X indisponível", attr)
	}
	if size == 0 {
		return []byte{}, nil
	}
	val := alloc(int(size))
	defer val.free()
	tpl.putPtr(4, val.p)
	if err := n.call("C_GetAttributeValue", uintptr(session), uintptr(object), tpl.p, 1); err != nil {
		return nil, err
	}
	got := min(int(tpl.u32(4+ptrSize)), int(size))
	return append([]byte(nil), val.bytes()[:got]...), nil
}

func (n *native) Sign(session, key, mechanism uint32, data []byte) ([]byte, error) {
	mech := alloc(attrSize)
	defer mech.free()
	mech.putU32(0, mechanism)
	if err := n.call("C_SignInit", uintptr(session), mech.p, uintptr(key)); err != nil {
		return nil, err
	}
	in := alloc(len(data))
	defer in.free()
	copy(in.bytes(), data)
	const maxSig = 1024 // RSA até 8192 bits
	sig := alloc(maxSig)
	defer sig.free()
	sigLen := alloc(4)
	defer sigLen.free()
	sigLen.putU32(0, maxSig)
	if err := n.call("C_Sign", uintptr(session), in.p, uintptr(len(data)), sig.p, sigLen.p); err != nil {
		return nil, err
	}
	got := min(int(sigLen.u32(0)), maxSig)
	return append([]byte(nil), sig.bytes()[:got]...), nil
}
