package pkcs12

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"unicode/utf16"

	"assinador/agent/internal/keys"
)

var (
	// Content types (PKCS#7)
	oidDataContentType          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedDataContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}

	// Bag types (PKCS#12)
	oidKeyBag               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidPKCS8ShroudedKeyBag  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidSafeContentsBag      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 6}
	oidCertTypeX509         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidFriendlyName         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidLocalKeyID           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}

	// Hashes / HMACs
	oidSHA1          = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA224        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidHMACWithSHA1  = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA224 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	// PBE / PBES2 / PBMAC1
	oidPBEWithSHAAnd3KeyTripleDESCBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBEWithSHAAnd2KeyTripleDESCBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 4}
	oidPBEWithSHAAnd128BitRC2CBC     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 5}
	oidPBEWithSHAAnd40BitRC2CBC      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
	oidPBKDF2                        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidPBES2                         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBMAC1                        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}

	// Cifras PBES2
	oidDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type pfxPDU struct {
	Version  int
	AuthSafe contentInfo
	MacData  macData `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

type macData struct {
	Mac        digestInfo
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type encryptedData struct {
	Version              int
	EncryptedContentInfo encryptedContentInfo
}

type encryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}

type encryptedPrivateKeyInfo struct {
	AlgorithmIdentifier pkix.AlgorithmIdentifier
	EncryptedData       []byte
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue     `asn1:"tag:0,explicit"`
	Attributes []pkcs12Attribute `asn1:"set,optional"`
}

type pkcs12Attribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

type pbes2Params struct {
	KDF              pkix.AlgorithmIdentifier
	EncryptionScheme pkix.AlgorithmIdentifier
}

type pbmac1Params struct {
	KDF        pkix.AlgorithmIdentifier
	AuthScheme pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

type decodedKeyEntry struct {
	signer       crypto.Signer
	friendlyName string
	localKeyID   []byte
}

type decodedPKCS12 struct {
	signer       crypto.Signer
	cert         *x509.Certificate
	chain        []*x509.Certificate
	friendlyName string
}

// decodePKCS12 decodifica arquivos PKCS#12 (.p12 / .pfx) codificados em BER ou DER
// conforme RFC 7292 (compatível com OpenSSL, Java Keytool, Bouncy Castle, Windows e ICP-Brasil).
func decodePKCS12(raw []byte, password string) (*decodedPKCS12, error) {
	// 1. Converte o invólucro externo de BER para DER preservando o conteúdo exato de AuthSafe.Content.
	outerDER, err := ber2der(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: erro ASN.1: %v", keys.ErrInvalidKeystore, err)
	}

	var pfx pfxPDU
	if err := unmarshalStrict(outerDER, &pfx); err != nil {
		return nil, fmt.Errorf("%w: falha ao ler PFX: %v", keys.ErrInvalidKeystore, err)
	}
	if pfx.Version != 3 {
		return nil, fmt.Errorf("%w: versão PFX não suportada (%d)", keys.ErrInvalidKeystore, pfx.Version)
	}
	if !pfx.AuthSafe.ContentType.Equal(oidDataContentType) {
		return nil, fmt.Errorf("%w: apenas PKCS#12 protegido por senha é suportado", keys.ErrInvalidKeystore)
	}

	// Extrai os bytes exatos da OCTET STRING de AuthSafe.Content (sobre os quais o MAC foi calculado).
	var authSafeBytes []byte
	if err := unmarshalStrict(pfx.AuthSafe.Content.Bytes, &authSafeBytes); err != nil {
		return nil, fmt.Errorf("%w: AuthSafe inválido: %v", keys.ErrInvalidKeystore, err)
	}

	bmpPassword, err := encodeBMPString(password)
	if err != nil {
		return nil, keys.ErrInvalidPIN
	}
	defer clear(bmpPassword)

	// 2. Verifica MAC sobre os bytes originais (antes de qualquer conversão BER->DER do interior).
	if len(pfx.MacData.Mac.Algorithm.Algorithm) > 0 {
		if err := verifyMac(&pfx.MacData, authSafeBytes, password, bmpPassword); err != nil {
			if errors.Is(err, keys.ErrInvalidPIN) && password == "" {
				// Alguns geradores usam senha vazia como []byte(nil) em vez de "\x00\x00".
				if err2 := verifyMac(&pfx.MacData, authSafeBytes, "", nil); err2 == nil {
					bmpPassword = nil
					err = nil
				}
			}
			if err != nil {
				return nil, err
			}
		}
	}

	// 3. Converte o conteúdo interno AuthenticatedSafe de BER para DER.
	authSafeDER, err := ber2der(authSafeBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: AuthenticatedSafe BER inválido: %v", keys.ErrInvalidKeystore, err)
	}

	var authSafe []contentInfo
	if err := unmarshalStrict(authSafeDER, &authSafe); err != nil {
		return nil, fmt.Errorf("%w: AuthenticatedSafe inválido: %v", keys.ErrInvalidKeystore, err)
	}

	// 4. Descriptografa e coleta certificados e chaves de todos os SafeBags.
	var certs []*x509.Certificate
	var keyEntries []decodedKeyEntry
	for _, ci := range authSafe {
		var rawSafeContents []byte
		switch {
		case ci.ContentType.Equal(oidDataContentType):
			if err := unmarshalStrict(ci.Content.Bytes, &rawSafeContents); err != nil {
				return nil, fmt.Errorf("%w: ContentInfo data inválido: %v", keys.ErrInvalidKeystore, err)
			}

		case ci.ContentType.Equal(oidEncryptedDataContentType):
			var enc encryptedData
			if err := unmarshalStrict(ci.Content.Bytes, &enc); err != nil {
				return nil, fmt.Errorf("%w: EncryptedData inválido: %v", keys.ErrInvalidKeystore, err)
			}
			if enc.Version != 0 {
				return nil, fmt.Errorf("%w: versão de EncryptedData não suportada (%d)", keys.ErrInvalidKeystore, enc.Version)
			}
			ciphertext, err := extractEncryptedContent(enc.EncryptedContentInfo.EncryptedContent)
			if err != nil {
				return nil, fmt.Errorf("%w: EncryptedContent inválido: %v", keys.ErrInvalidKeystore, err)
			}
			rawSafeContents, err = pbDecrypt(enc.EncryptedContentInfo.ContentEncryptionAlgorithm, ciphertext, password, bmpPassword)
			if err != nil {
				return nil, err
			}

		default:
			continue
		}

		if len(rawSafeContents) == 0 {
			continue
		}

		// Converte SafeContents descriptografado de BER para DER (OpenSSL/Bouncy Castle usam BER aqui também).
		scDER, err := ber2der(rawSafeContents)
		clear(rawSafeContents)
		if err != nil {
			return nil, fmt.Errorf("%w: SafeContents BER inválido: %v", keys.ErrInvalidKeystore, err)
		}

		var bags []safeBag
		if err := unmarshalStrict(scDER, &bags); err != nil {
			clear(scDER)
			return nil, fmt.Errorf("%w: SafeContents inválido: %v", keys.ErrInvalidKeystore, err)
		}

		collectErr := collectBags(bags, password, bmpPassword, &certs, &keyEntries, 0)
		clear(scDER)
		if collectErr != nil {
			return nil, collectErr
		}
	}

	if len(keyEntries) == 0 {
		return nil, fmt.Errorf("%w: nenhuma chave privada encontrada no keystore", keys.ErrInvalidKeystore)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: nenhum certificado encontrado no keystore", keys.ErrInvalidKeystore)
	}

	// 6. Casa cada chave privada com o certificado correspondente pela igualdade da chave pública
	// (não depende da ordem dos certificados dentro do .p12).
	var chosenKey *decodedKeyEntry
	var leafCert *x509.Certificate
	var chain []*x509.Certificate

	for i := range keyEntries {
		for _, c := range certs {
			if publicKeyMatches(keyEntries[i].signer.Public(), c.PublicKey) {
				chosenKey = &keyEntries[i]
				leafCert = c
				break
			}
		}
		if chosenKey != nil {
			break
		}
	}

	if chosenKey == nil || leafCert == nil {
		return nil, keys.ErrKeyMismatch
	}

	for _, c := range certs {
		if !bytes.Equal(c.Raw, leafCert.Raw) {
			chain = append(chain, c)
		}
	}

	return &decodedPKCS12{
		signer:       chosenKey.signer,
		cert:         leafCert,
		chain:        chain,
		friendlyName: chosenKey.friendlyName,
	}, nil
}

func collectBags(bags []safeBag, password string, bmpPassword []byte, certs *[]*x509.Certificate, keyEntries *[]decodedKeyEntry, depth int) error {
	if depth > 8 {
		return fmt.Errorf("%w: aninhamento excessivo de SafeBags", keys.ErrInvalidKeystore)
	}
	for _, bag := range bags {
		switch {
		case bag.ID.Equal(oidCertBag):
			var cb certBag
			if err := unmarshalStrict(bag.Value.Bytes, &cb); err != nil {
				return fmt.Errorf("%w: CertBag inválido: %v", keys.ErrInvalidKeystore, err)
			}
			if !cb.ID.Equal(oidCertTypeX509) {
				continue
			}
			parsed, err := x509.ParseCertificates(cb.Data)
			if err != nil {
				return fmt.Errorf("%w: certificado X.509 inválido: %v", keys.ErrInvalidKeystore, err)
			}
			*certs = append(*certs, parsed...)

		case bag.ID.Equal(oidKeyBag):
			signer, err := parsePrivateKeyDER(bag.Value.Bytes)
			if err != nil {
				return err
			}
			*keyEntries = append(*keyEntries, decodedKeyEntry{
				signer:       signer,
				friendlyName: bagFriendlyName(bag.Attributes),
				localKeyID:   bagLocalKeyID(bag.Attributes),
			})

		case bag.ID.Equal(oidPKCS8ShroudedKeyBag):
			var epki encryptedPrivateKeyInfo
			if err := unmarshalStrict(bag.Value.Bytes, &epki); err != nil {
				return fmt.Errorf("%w: ShroudedKeyBag inválido: %v", keys.ErrInvalidKeystore, err)
			}
			keyBytes, err := pbDecrypt(epki.AlgorithmIdentifier, epki.EncryptedData, password, bmpPassword)
			if err != nil {
				return err
			}
			keyDER, berErr := ber2der(keyBytes)
			clear(keyBytes)
			if berErr != nil {
				return keys.ErrInvalidPIN
			}
			signer, err := parsePrivateKeyDER(keyDER)
			clear(keyDER)
			if err != nil {
				return err
			}
			*keyEntries = append(*keyEntries, decodedKeyEntry{
				signer:       signer,
				friendlyName: bagFriendlyName(bag.Attributes),
				localKeyID:   bagLocalKeyID(bag.Attributes),
			})

		case bag.ID.Equal(oidSafeContentsBag):
			var nested []safeBag
			if err := unmarshalStrict(bag.Value.Bytes, &nested); err != nil {
				return fmt.Errorf("%w: SafeContentsBag aninhado inválido: %v", keys.ErrInvalidKeystore, err)
			}
			if err := collectBags(nested, password, bmpPassword, certs, keyEntries, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func parsePrivateKeyDER(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, keys.ErrUnsupportedKeyType
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("%w: formato de chave privada não reconhecido", keys.ErrInvalidKeystore)
}

func extractEncryptedContent(raw asn1.RawValue) ([]byte, error) {
	if len(raw.Bytes) == 0 {
		return nil, nil
	}
	if !raw.IsCompound {
		return raw.Bytes, nil
	}
	return concatOctetStringChunks(raw.Bytes)
}

func verifyMac(md *macData, message []byte, password string, bmpPassword []byte) error {
	alg := md.Mac.Algorithm.Algorithm
	if alg.Equal(oidPBMAC1) {
		return verifyPBMAC1(md, message, password)
	}

	hNew, err := hashForOID(alg)
	if err != nil {
		return fmt.Errorf("%w: algoritmo MAC não suportado (%s)", keys.ErrInvalidKeystore, alg.String())
	}
	iterations := md.Iterations
	if iterations <= 0 {
		iterations = 1
	}

	keyLen := hNew().Size()
	macKey := pkcs12KDF(hNew, md.MacSalt, bmpPassword, iterations, 3, keyLen)
	defer clear(macKey)

	mac := hmac.New(hNew, macKey)
	mac.Write(message)
	expected := mac.Sum(nil)
	if !hmac.Equal(md.Mac.Digest, expected) {
		return keys.ErrInvalidPIN
	}
	return nil
}

func verifyPBMAC1(md *macData, message []byte, password string) error {
	var params pbmac1Params
	if err := unmarshalStrict(md.Mac.Algorithm.Parameters.FullBytes, &params); err != nil {
		return fmt.Errorf("%w: parâmetros PBMAC1 inválidos: %v", keys.ErrInvalidKeystore, err)
	}
	if !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return fmt.Errorf("%w: KDF PBMAC1 não suportado", keys.ErrInvalidKeystore)
	}
	var kdfParams pbkdf2Params
	if err := unmarshalStrict(params.KDF.Parameters.FullBytes, &kdfParams); err != nil {
		return fmt.Errorf("%w: parâmetros PBKDF2 inválidos: %v", keys.ErrInvalidKeystore, err)
	}
	kdfHash, err := prfHashForOID(kdfParams.PRF.Algorithm)
	if err != nil {
		return err
	}
	authHash, err := prfHashForOID(params.AuthScheme.Algorithm)
	if err != nil {
		return err
	}
	keyLen := kdfParams.KeyLength
	if keyLen <= 0 {
		keyLen = authHash().Size()
	}
	macKey, err := pbkdf2.Key(kdfHash, password, kdfParams.Salt, kdfParams.Iterations, keyLen)
	if err != nil {
		return err
	}
	defer clear(macKey)

	mac := hmac.New(authHash, macKey)
	mac.Write(message)
	if !hmac.Equal(md.Mac.Digest, mac.Sum(nil)) {
		return keys.ErrInvalidPIN
	}
	return nil
}

func pbDecrypt(alg pkix.AlgorithmIdentifier, ciphertext []byte, password string, bmpPassword []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}

	var block cipher.Block
	var iv []byte
	var err error

	switch {
	case alg.Algorithm.Equal(oidPBES2):
		block, iv, err = pbes2BlockAndIV(alg.Parameters.FullBytes, password)
	case alg.Algorithm.Equal(oidPBEWithSHAAnd3KeyTripleDESCBC):
		block, iv, err = pkcs12PBEBlockAndIV(alg.Parameters.FullBytes, bmpPassword, 24, 8, func(k []byte) (cipher.Block, error) {
			return des.NewTripleDESCipher(k)
		})
	case alg.Algorithm.Equal(oidPBEWithSHAAnd2KeyTripleDESCBC):
		block, iv, err = pkcs12PBEBlockAndIV(alg.Parameters.FullBytes, bmpPassword, 16, 8, func(k []byte) (cipher.Block, error) {
			k24 := make([]byte, 24)
			copy(k24[0:16], k)
			copy(k24[16:24], k[0:8])
			defer clear(k24)
			return des.NewTripleDESCipher(k24)
		})
	case alg.Algorithm.Equal(oidPBEWithSHAAnd128BitRC2CBC):
		block, iv, err = pkcs12PBEBlockAndIV(alg.Parameters.FullBytes, bmpPassword, 16, 8, func(k []byte) (cipher.Block, error) {
			return newRC2Cipher(k, 128)
		})
	case alg.Algorithm.Equal(oidPBEWithSHAAnd40BitRC2CBC):
		block, iv, err = pkcs12PBEBlockAndIV(alg.Parameters.FullBytes, bmpPassword, 5, 8, func(k []byte) (cipher.Block, error) {
			return newRC2Cipher(k, 40)
		})
	default:
		return nil, fmt.Errorf("%w: algoritmo de cifragem PBE não suportado (%s)", keys.ErrInvalidKeystore, alg.Algorithm.String())
	}
	if err != nil {
		return nil, err
	}

	bs := block.BlockSize()
	if len(ciphertext)%bs != 0 {
		return nil, keys.ErrInvalidPIN
	}
	if len(iv) != bs {
		return nil, fmt.Errorf("%w: IV com tamanho inválido", keys.ErrInvalidKeystore)
	}

	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)

	unpadded, err := unpadPKCS7(plain, bs)
	if err != nil {
		clear(plain)
		return nil, keys.ErrInvalidPIN
	}
	return unpadded, nil
}

func pkcs12PBEBlockAndIV(paramBytes, bmpPassword []byte, keyLen, ivLen int, makeBlock func([]byte) (cipher.Block, error)) (cipher.Block, []byte, error) {
	var p pbeParams
	if err := unmarshalStrict(paramBytes, &p); err != nil {
		return nil, nil, fmt.Errorf("%w: parâmetros PBE inválidos: %v", keys.ErrInvalidKeystore, err)
	}
	if p.Iterations <= 0 {
		p.Iterations = 1
	}
	key := pkcs12KDF(sha1.New, p.Salt, bmpPassword, p.Iterations, 1, keyLen)
	defer clear(key)
	iv := pkcs12KDF(sha1.New, p.Salt, bmpPassword, p.Iterations, 2, ivLen)
	block, err := makeBlock(key)
	if err != nil {
		return nil, nil, err
	}
	return block, iv, nil
}

func pbes2BlockAndIV(paramBytes []byte, password string) (cipher.Block, []byte, error) {
	var p pbes2Params
	if err := unmarshalStrict(paramBytes, &p); err != nil {
		return nil, nil, fmt.Errorf("%w: parâmetros PBES2 inválidos: %v", keys.ErrInvalidKeystore, err)
	}
	if !p.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, nil, fmt.Errorf("%w: KDF PBES2 não suportado (%s)", keys.ErrInvalidKeystore, p.KDF.Algorithm.String())
	}
	var kp pbkdf2Params
	if err := unmarshalStrict(p.KDF.Parameters.FullBytes, &kp); err != nil {
		return nil, nil, fmt.Errorf("%w: parâmetros PBKDF2 inválidos: %v", keys.ErrInvalidKeystore, err)
	}
	prf, err := prfHashForOID(kp.PRF.Algorithm)
	if err != nil {
		return nil, nil, err
	}

	var keyLen int
	var makeBlock func([]byte) (cipher.Block, error)
	switch {
	case p.EncryptionScheme.Algorithm.Equal(oidAES128CBC):
		keyLen, makeBlock = 16, aes.NewCipher
	case p.EncryptionScheme.Algorithm.Equal(oidAES192CBC):
		keyLen, makeBlock = 24, aes.NewCipher
	case p.EncryptionScheme.Algorithm.Equal(oidAES256CBC):
		keyLen, makeBlock = 32, aes.NewCipher
	case p.EncryptionScheme.Algorithm.Equal(oidDESEDE3CBC):
		keyLen, makeBlock = 24, des.NewTripleDESCipher
	default:
		return nil, nil, fmt.Errorf("%w: cifra PBES2 não suportada (%s)", keys.ErrInvalidKeystore, p.EncryptionScheme.Algorithm.String())
	}

	var iv []byte
	if err := unmarshalStrict(p.EncryptionScheme.Parameters.FullBytes, &iv); err != nil {
		return nil, nil, fmt.Errorf("%w: IV PBES2 inválido: %v", keys.ErrInvalidKeystore, err)
	}

	key, err := pbkdf2.Key(prf, password, kp.Salt, kp.Iterations, keyLen)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)

	block, err := makeBlock(key)
	if err != nil {
		return nil, nil, err
	}
	return block, iv, nil
}

// pkcs12KDF implementa a função de derivação de chave da RFC 7292 Apêndice B.2.
func pkcs12KDF(hNew func() hash.Hash, salt, password []byte, iterations int, id byte, desiredLen int) []byte {
	h := hNew()
	v := h.BlockSize()
	u := h.Size()

	D := bytes.Repeat([]byte{id}, v)
	S := padRepeat(salt, v)
	P := padRepeat(password, v)

	I := make([]byte, len(S)+len(P))
	copy(I, S)
	copy(I[len(S):], P)
	defer clear(I)

	numBlocks := (desiredLen + u - 1) / u
	out := make([]byte, 0, numBlocks*u)
	one := big.NewInt(1)
	mod := new(big.Int).Lsh(big.NewInt(1), uint(8*v))

	for blockIdx := 0; blockIdx < numBlocks; blockIdx++ {
		h.Reset()
		h.Write(D)
		h.Write(I)
		A := h.Sum(nil)
		for iter := 1; iter < iterations; iter++ {
			h.Reset()
			h.Write(A)
			A = h.Sum(A[:0])
		}
		out = append(out, A...)

		if blockIdx < numBlocks-1 {
			B := make([]byte, v)
			for i := range B {
				B[i] = A[i%len(A)]
			}
			bInt := new(big.Int).SetBytes(B)
			bInt.Add(bInt, one)

			for off := 0; off < len(I); off += v {
				ij := new(big.Int).SetBytes(I[off : off+v])
				ij.Add(ij, bInt)
				ij.Mod(ij, mod)
				ij.FillBytes(I[off : off+v])
			}
		}
	}
	return out[:desiredLen]
}

func padRepeat(in []byte, blockLen int) []byte {
	if len(in) == 0 {
		return nil
	}
	n := ((len(in) + blockLen - 1) / blockLen) * blockLen
	out := make([]byte, n)
	for i := range out {
		out[i] = in[i%len(in)]
	}
	return out
}

func unpadPKCS7(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("padding inválido")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("padding inválido")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if int(data[i]) != padLen {
			return nil, errors.New("padding inválido")
		}
	}
	return data[:len(data)-padLen], nil
}

func encodeBMPString(s string) ([]byte, error) {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, (len(u16)+1)*2)
	for i, c := range u16 {
		binary.BigEndian.PutUint16(out[2*i:2*i+2], c)
	}
	// Os 2 últimos bytes permanecem 0x00, 0x00 (terminador nulo conforme RFC 7292).
	return out, nil
}

func decodeBMPStringBytes(b []byte) string {
	if len(b)%2 != 0 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.BigEndian.Uint16(b[2*i : 2*i+2])
	}
	if len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return string(utf16.Decode(u16))
}

func bagFriendlyName(attrs []pkcs12Attribute) string {
	for _, a := range attrs {
		if !a.ID.Equal(oidFriendlyName) {
			continue
		}
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(a.Value.Bytes, &raw); err == nil {
			if raw.Tag == 30 { // BMPString
				return decodeBMPStringBytes(raw.Bytes)
			}
			return string(raw.Bytes)
		}
	}
	return ""
}

func bagLocalKeyID(attrs []pkcs12Attribute) []byte {
	for _, a := range attrs {
		if !a.ID.Equal(oidLocalKeyID) {
			continue
		}
		var id []byte
		if _, err := asn1.Unmarshal(a.Value.Bytes, &id); err == nil {
			return id
		}
	}
	return nil
}

func hashForOID(oid asn1.ObjectIdentifier) (func() hash.Hash, error) {
	switch {
	case oid.Equal(oidSHA1):
		return sha1.New, nil
	case oid.Equal(oidSHA224):
		return sha256.New224, nil
	case oid.Equal(oidSHA256):
		return sha256.New, nil
	case oid.Equal(oidSHA384):
		return sha512.New384, nil
	case oid.Equal(oidSHA512):
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("hash OID não suportado: %s", oid.String())
	}
}

func prfHashForOID(oid asn1.ObjectIdentifier) (func() hash.Hash, error) {
	switch {
	case len(oid) == 0 || oid.Equal(oidHMACWithSHA1):
		return sha1.New, nil
	case oid.Equal(oidHMACWithSHA224):
		return sha256.New224, nil
	case oid.Equal(oidHMACWithSHA256):
		return sha256.New, nil
	case oid.Equal(oidHMACWithSHA384):
		return sha512.New384, nil
	case oid.Equal(oidHMACWithSHA512):
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("PRF OID não suportado: %s", oid.String())
	}
}

func publicKeyMatches(a, b crypto.PublicKey) bool {
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	if eq, ok := a.(equaler); ok {
		return eq.Equal(b)
	}
	return false
}

func unmarshalStrict(in []byte, out any) error {
	rest, err := asn1.Unmarshal(in, out)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("dados excedentes (%d bytes)", len(rest))
	}
	return nil
}
