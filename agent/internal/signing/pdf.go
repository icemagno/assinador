package signing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var byteRangeRe = regexp.MustCompile(`/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)

// ErrPreparedMismatch indica que o PDF preparado pelo servidor não é o documento esperado
// acrescido de uma assinatura — o agente se recusa a assinar.
var ErrPreparedMismatch = errors.New("o PDF preparado pelo servidor não corresponde ao documento atual")

// VerifyPrepared confere o PDF preparado antes de assinar (leitura mínima de PDF) e devolve os
// bytes cobertos pela assinatura:
//   - o documento atual (base) tem o SHA-256 informado pelo servidor;
//   - o preparado começa exatamente com o documento atual (só houve acréscimo);
//   - o /ByteRange está no acréscimo, cobre o arquivo inteiro menos o /Contents reservado,
//     e o /Contents está vazio (zeros).
func VerifyPrepared(base []byte, baseSHA256Hex string, prepared []byte) ([]byte, error) {
	sum := sha256.Sum256(base)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(baseSHA256Hex)) {
		return nil, fmt.Errorf("%w: o documento mudou (SHA-256 diferente)", ErrPreparedMismatch)
	}
	if len(prepared) <= len(base) || !bytes.Equal(prepared[:len(base)], base) {
		return nil, fmt.Errorf("%w: o conteúdo existente foi alterado", ErrPreparedMismatch)
	}

	increment := prepared[len(base):]
	all := byteRangeRe.FindAllSubmatch(increment, -1)
	if len(all) == 0 {
		return nil, fmt.Errorf("%w: /ByteRange não encontrado no acréscimo", ErrPreparedMismatch)
	}
	m := all[len(all)-1]
	var br [4]int
	for i := 0; i < 4; i++ {
		v, err := strconv.Atoi(string(m[i+1]))
		if err != nil {
			return nil, fmt.Errorf("%w: /ByteRange inválido", ErrPreparedMismatch)
		}
		br[i] = v
	}
	if br[0] != 0 || br[1] <= len(base) || br[2] <= br[1] || br[2]+br[3] != len(prepared) {
		return nil, fmt.Errorf("%w: /ByteRange não cobre o documento corretamente", ErrPreparedMismatch)
	}
	if prepared[br[1]] != '<' || prepared[br[2]-1] != '>' {
		return nil, fmt.Errorf("%w: /Contents fora do lugar", ErrPreparedMismatch)
	}
	for _, c := range prepared[br[1]+1 : br[2]-1] {
		if c != '0' {
			return nil, fmt.Errorf("%w: /Contents não está vazio", ErrPreparedMismatch)
		}
	}

	content := make([]byte, 0, br[1]+br[3])
	content = append(content, prepared[:br[1]]...)
	content = append(content, prepared[br[2]:br[2]+br[3]]...)
	return content, nil
}
