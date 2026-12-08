package tray

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"runtime"
)

// buildTrayIcon gera o ícone 32x32 do agente (escudo institucional com marca de verificação).
// keyOpen=false -> azul marinho (#1e3a5f); keyOpen=true -> verde-petróleo (#0f766e).
// No Windows retorna .ico (DIB 32-bit BGRA + máscara AND); no Linux/macOS retorna .png.
func buildTrayIcon(keyOpen bool) []byte {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	bg := color.NRGBA{R: 0x1e, G: 0x3a, B: 0x5f, A: 0xff}
	border := color.NRGBA{R: 0x93, G: 0xc5, B: 0xfd, A: 0xff}
	mark := color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
	if keyOpen {
		bg = color.NRGBA{R: 0x0f, G: 0x76, B: 0x6e, A: 0xff}
		border = color.NRGBA{R: 0x86, G: 0xef, B: 0xac, A: 0xff}
	}

	// Desenha um escudo limpo e simétrico (com borda de 2 px).
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			inShield, onBorder := shieldPixel(x, y, size)
			if !inShield {
				continue
			}
			if onBorder {
				img.SetNRGBA(x, y, border)
			} else {
				img.SetNRGBA(x, y, bg)
			}
		}
	}

	// Desenha o símbolo de verificação (✓) no centro do escudo.
	drawThickLine(img, 9, 16, 14, 21, 2, mark)
	drawThickLine(img, 14, 21, 23, 11, 2, mark)

	if runtime.GOOS == "windows" {
		return encodeICO(img)
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func shieldPixel(x, y, size int) (inside bool, border bool) {
	if y < 2 || y > size-3 {
		return false, false
	}
	// Largura horizontal do escudo conforme a altura y:
	// topo largo (x=4..27), afinando em curva suave a partir de y=17 até a ponta em y=29.
	halfW := 12.0
	if y > 16 {
		t := float64(y-16) / float64(size-3-16) // 0..1
		halfW = 12.0 * (1.0 - t*t)
	}
	cx := float64(size-1) / 2.0
	dx := float64(x) - cx
	if dx < 0 {
		dx = -dx
	}
	if dx > halfW {
		return false, false
	}
	onEdge := y <= 3 || y >= size-4 || (halfW-dx) < 1.8
	return true, onEdge
}

func drawThickLine(img *image.NRGBA, x0, y0, x1, y1, radius int, c color.NRGBA) {
	steps := maxInt(absInt(x1-x0), absInt(y1-y0)) * 2
	if steps == 0 {
		steps = 1
	}
	for i := 0; i <= steps; i++ {
		fx := float64(x0) + float64(x1-x0)*float64(i)/float64(steps)
		fy := float64(y0) + float64(y1-y0)*float64(i)/float64(steps)
		px, py := int(fx+0.5), int(fy+0.5)
		for dy := -radius; dy <= radius; dy++ {
			for dx := -radius; dx <= radius; dx++ {
				if dx*dx+dy*dy <= radius*radius {
					img.SetNRGBA(px+dx, py+dy, c)
				}
			}
		}
	}
}

// encodeICO gera um arquivo .ico padrão (DIB 32-bit BGRA bottom-up + máscara AND),
// compatível com LoadImageW em todas as versões do Windows.
func encodeICO(img *image.NRGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()

	xorSize := w * h * 4
	andRowBytes := ((w + 31) / 32) * 4
	andSize := andRowBytes * h
	dibHeaderSize := 40
	imageSize := dibHeaderSize + xorSize + andSize

	var buf bytes.Buffer
	// ICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // type = ICO
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // count = 1

	// ICONDIRENTRY (16 bytes)
	buf.WriteByte(byte(w))
	buf.WriteByte(byte(h))
	buf.WriteByte(0) // color count
	buf.WriteByte(0) // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))         // planes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))        // bpp
	_ = binary.Write(&buf, binary.LittleEndian, uint32(imageSize)) // bytes in res
	_ = binary.Write(&buf, binary.LittleEndian, uint32(6+16))      // offset

	// BITMAPINFOHEADER (40 bytes) — height = 2*h (XOR + AND)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(dibHeaderSize))
	_ = binary.Write(&buf, binary.LittleEndian, int32(w))
	_ = binary.Write(&buf, binary.LittleEndian, int32(h*2))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // BI_RGB
	_ = binary.Write(&buf, binary.LittleEndian, uint32(xorSize+andSize))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))

	// Pixels XOR em ordem bottom-up (BGRA)
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			buf.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}

	// Máscara AND (1 = transparente, 0 = opaco), ordem bottom-up
	andRow := make([]byte, andRowBytes)
	for y := h - 1; y >= 0; y-- {
		clear(andRow)
		for x := 0; x < w; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				andRow[x/8] |= 1 << (7 - uint(x%8))
			}
		}
		buf.Write(andRow)
	}

	return buf.Bytes()
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
