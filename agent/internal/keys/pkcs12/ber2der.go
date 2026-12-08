package pkcs12

import (
	"bytes"
	"errors"
	"fmt"
)

const maxASN1Depth = 64

// ber2der converte uma estrutura ASN.1 codificada em BER (incluindo comprimentos
// indefinidos 0x80...0x00 0x00 e OCTET STRINGs construídas 0x24) para DER estrito,
// preservando byte a byte o conteúdo de tags primitivas (essencial para integridade
// do MAC PKCS#12 e dos certificados X.509).
func ber2der(in []byte) ([]byte, error) {
	if len(in) == 0 {
		return nil, errors.New("asn1: entrada vazia")
	}
	out, consumed, err := convertBERObject(in, 0)
	if err != nil {
		return nil, err
	}
	if consumed != len(in) {
		// Ignora apenas zeros finais de padding eventual? Em PKCS#12 válido não deve haver lixo.
		return nil, fmt.Errorf("asn1: %d bytes excedentes após o objeto raiz", len(in)-consumed)
	}
	return out, nil
}

func convertBERObject(data []byte, depth int) ([]byte, int, error) {
	if depth > maxASN1Depth {
		return nil, 0, errors.New("asn1: profundidade máxima excedida")
	}
	if len(data) < 2 {
		return nil, 0, errors.New("asn1: objeto truncado")
	}

	// 1. Lê identificador (tag), suportando forma curta e forma longa (>= 31).
	offset := 0
	firstByte := data[offset]
	class := firstByte >> 6
	constructed := (firstByte & 0x20) != 0
	tagNum := int(firstByte & 0x1f)
	offset++

	if tagNum == 0x1f {
		tagNum = 0
		for {
			if offset >= len(data) {
				return nil, 0, errors.New("asn1: tag longa truncada")
			}
			b := data[offset]
			offset++
			tagNum = (tagNum << 7) | int(b&0x7f)
			if (b & 0x80) == 0 {
				break
			}
		}
	}
	tagBytes := data[:offset]

	// 2. Lê comprimento (curto, longo ou indefinido 0x80).
	if offset >= len(data) {
		return nil, 0, errors.New("asn1: comprimento ausente")
	}
	lenByte := data[offset]
	offset++

	indefinite := false
	contentLen := 0

	switch {
	case lenByte < 0x80:
		contentLen = int(lenByte)
	case lenByte == 0x80:
		if !constructed {
			return nil, 0, errors.New("asn1: comprimento indefinido em tag primitiva")
		}
		indefinite = true
	default:
		numOctets := int(lenByte & 0x7f)
		if numOctets > 4 || offset+numOctets > len(data) {
			return nil, 0, errors.New("asn1: comprimento longo inválido ou truncado")
		}
		for i := 0; i < numOctets; i++ {
			contentLen = (contentLen << 8) | int(data[offset+i])
		}
		offset += numOctets
	}

	// 3. Tag primitiva: copia os bytes exatos sem tocar no conteúdo.
	if !constructed {
		if offset+contentLen > len(data) {
			return nil, 0, errors.New("asn1: conteúdo primitivo truncado")
		}
		val := data[offset : offset+contentLen]
		var buf bytes.Buffer
		buf.Write(tagBytes)
		writeDERLength(&buf, len(val))
		buf.Write(val)
		return buf.Bytes(), offset + contentLen, nil
	}

	// 4. Tag construída: percorre filhos até o fim (EOC 0x00 0x00 ou contentLen).
	var children bytes.Buffer
	var octetChunks bytes.Buffer
	isConstructedOctetString := (class == 0 && tagNum == 4)

	if indefinite {
		for {
			if offset+2 > len(data) {
				return nil, 0, errors.New("asn1: terminador EOC (00 00) ausente em comprimento indefinido")
			}
			if data[offset] == 0x00 && data[offset+1] == 0x00 {
				offset += 2
				break
			}
			child, n, err := convertBERObject(data[offset:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			if isConstructedOctetString {
				chunk, err := extractPrimitiveOctetString(child)
				if err != nil {
					return nil, 0, err
				}
				octetChunks.Write(chunk)
			} else {
				children.Write(child)
			}
			offset += n
		}
	} else {
		end := offset + contentLen
		if end > len(data) {
			return nil, 0, errors.New("asn1: conteúdo construído truncado")
		}
		for offset < end {
			child, n, err := convertBERObject(data[offset:end], depth+1)
			if err != nil {
				return nil, 0, err
			}
			if isConstructedOctetString {
				chunk, err := extractPrimitiveOctetString(child)
				if err != nil {
					return nil, 0, err
				}
				octetChunks.Write(chunk)
			} else {
				children.Write(child)
			}
			offset += n
		}
	}

	var out bytes.Buffer
	if isConstructedOctetString {
		// Converte OCTET STRING construída (0x24) em OCTET STRING primitiva (0x04) conforme DER.
		out.WriteByte(0x04)
		writeDERLength(&out, octetChunks.Len())
		out.Write(octetChunks.Bytes())
	} else {
		out.Write(tagBytes)
		writeDERLength(&out, children.Len())
		out.Write(children.Bytes())
	}
	return out.Bytes(), offset, nil
}

// extractPrimitiveOctetString extrai o payload de uma OCTET STRING DER primitiva (0x04).
func extractPrimitiveOctetString(der []byte) ([]byte, error) {
	if len(der) < 2 || der[0] != 0x04 {
		return nil, errors.New("asn1: filho de OCTET STRING construída não é OCTET STRING")
	}
	off := 1
	lb := der[off]
	off++
	length := 0
	if lb < 0x80 {
		length = int(lb)
	} else {
		n := int(lb & 0x7f)
		if n == 0 || n > 4 || off+n > len(der) {
			return nil, errors.New("asn1: comprimento inválido em OCTET STRING")
		}
		for i := 0; i < n; i++ {
			length = (length << 8) | int(der[off+i])
		}
		off += n
	}
	if off+length != len(der) {
		return nil, errors.New("asn1: OCTET STRING com comprimento inconsistente")
	}
	return der[off:], nil
}

// concatOctetStringChunks concatena os chunks de um campo [0] IMPLICIT OCTET STRING construído.
func concatOctetStringChunks(derChildren []byte) ([]byte, error) {
	var out bytes.Buffer
	rest := derChildren
	for len(rest) > 0 {
		child, n, err := convertBERObject(rest, 0)
		if err != nil {
			return nil, err
		}
		chunk, err := extractPrimitiveOctetString(child)
		if err != nil {
			return nil, err
		}
		out.Write(chunk)
		rest = rest[n:]
	}
	return out.Bytes(), nil
}

func writeDERLength(buf *bytes.Buffer, n int) {
	switch {
	case n < 0x80:
		buf.WriteByte(byte(n))
	case n <= 0xff:
		buf.WriteByte(0x81)
		buf.WriteByte(byte(n))
	case n <= 0xffff:
		buf.WriteByte(0x82)
		buf.WriteByte(byte(n >> 8))
		buf.WriteByte(byte(n))
	case n <= 0xffffff:
		buf.WriteByte(0x83)
		buf.WriteByte(byte(n >> 16))
		buf.WriteByte(byte(n >> 8))
		buf.WriteByte(byte(n))
	default:
		buf.WriteByte(0x84)
		buf.WriteByte(byte(n >> 24))
		buf.WriteByte(byte(n >> 16))
		buf.WriteByte(byte(n >> 8))
		buf.WriteByte(byte(n))
	}
}
