package files

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"hash"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/pkcs12"
)

var (
	// errPasswordNeeded: the file's certificate opens with a password the person must type.
	errPasswordNeeded = errors.New("the certificate needs its password")
	errPasswordWrong  = errors.New("the certificate password is wrong")
	errPKCS12         = errors.New("the certificate file (PKCS #12) is damaged or of a kind this app can't read")
)

// maxKDFIterations bounds the work a file can ask for. OpenSSL uses 2048, Windows 2000, Apple 1 to 100,000.
const maxKDFIterations = 5_000_000

// identity is a client certificate (with the ones it is signed by after it) and its key, as PEM.
type identity struct{ cert, key string }

// readIdentity opens a PKCS #12 file. x/crypto reads the old ciphers (RC2 and 3DES, what macOS and Windows export); what OpenSSL 3
// writes (PBES2) is read here.
func readIdentity(data []byte, password string) (identity, error) {
	if err := checkIterations(data); err != nil {
		return identity{}, err
	}
	var certs []*x509.Certificate
	var keyDER []byte
	blocks, err := pkcs12.ToPEM(data, password)
	switch {
	case err == nil:
		for _, b := range blocks {
			switch b.Type {
			case "CERTIFICATE":
				c, err := x509.ParseCertificate(b.Bytes)
				if err != nil {
					return identity{}, errPKCS12
				}
				certs = append(certs, c)
			case "PRIVATE KEY": // PKCS #1 or SEC 1 in spite of the name
				if keyDER, err = toPKCS8(b.Bytes); err != nil {
					return identity{}, err
				}
			}
		}
	case errors.Is(err, pkcs12.ErrIncorrectPassword):
		return identity{}, wrongPassword(password)
	default:
		if certs, keyDER, err = readModernPKCS12(data, password); err != nil {
			return identity{}, err
		}
	}
	if keyDER == nil || len(certs) == 0 {
		return identity{}, errors.New("the certificate file (PKCS #12) has no certificate with its key")
	}
	return makeIdentity(certs, keyDER)
}

func wrongPassword(password string) error {
	if password == "" {
		return errPasswordNeeded
	}
	return errPasswordWrong
}

func toPKCS8(der []byte) ([]byte, error) {
	var key any
	var err error
	if key, err = x509.ParsePKCS1PrivateKey(der); err != nil {
		if key, err = x509.ParseECPrivateKey(der); err != nil {
			if key, err = x509.ParsePKCS8PrivateKey(der); err != nil {
				return nil, errPKCS12
			}
		}
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// makeIdentity puts the certificate the key belongs to first: a file has them in any order.
func makeIdentity(certs []*x509.Certificate, keyDER []byte) (identity, error) {
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return identity{}, errPKCS12
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return identity{}, errPKCS12
	}
	pub := signer.Public()
	var leaf, rest strings.Builder
	for _, c := range certs {
		out := &rest
		if p, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && leaf.Len() == 0 && p.Equal(pub) {
			out = &leaf
		}
		_ = pem.Encode(out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	if leaf.Len() == 0 {
		return identity{}, errors.New("the certificate file (PKCS #12) has no certificate for its key")
	}
	return identity{cert: leaf.String() + rest.String(), key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}, nil
}

// ---- PKCS #12 as OpenSSL 3 writes it (RFC 7292 with PBES2)

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type pfx struct {
	Version  int
	AuthSafe contentInfo
	Mac      macData `asn1:"optional"`
}

type macData struct {
	Digest struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
	Salt       []byte
	Iterations int `asn1:"optional,default:1"`
}

type encryptedData struct {
	Version int
	Info    struct {
		Type      asn1.ObjectIdentifier
		Algorithm pkix.AlgorithmIdentifier
		Content   asn1.RawValue `asn1:"tag:0,optional"`
	}
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue `asn1:"tag:0,explicit"`
	Attributes asn1.RawValue `asn1:"set,optional"`
}

type encryptedKey struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidPBES2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidKeyBag        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedBag   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Cert      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
)

// digests are the hashes a MAC or PBKDF2 may name, by their own OID and their HMAC's.
var digests = map[string]struct {
	new   func() hash.Hash
	block int
}{
	"1.3.14.3.2.26":          {sha1.New, 64},
	"2.16.840.1.101.3.4.2.1": {sha256.New, 64},
	"2.16.840.1.101.3.4.2.2": {sha512.New384, 128},
	"2.16.840.1.101.3.4.2.3": {sha512.New, 128},
	"1.2.840.113549.2.7":     {sha1.New, 64},
	"1.2.840.113549.2.9":     {sha256.New, 64},
	"1.2.840.113549.2.10":    {sha512.New384, 128},
	"1.2.840.113549.2.11":    {sha512.New, 128},
}

var aesKeySizes = map[string]int{"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}

func readModernPKCS12(data []byte, password string) ([]*x509.Certificate, []byte, error) {
	var p pfx
	if rest, err := asn1.Unmarshal(data, &p); err != nil || len(rest) > 0 || p.Version != 3 || !p.AuthSafe.Type.Equal(oidData) {
		return nil, nil, errPKCS12
	}
	var safe []byte
	if _, err := asn1.Unmarshal(p.AuthSafe.Content.Bytes, &safe); err != nil {
		return nil, nil, errPKCS12
	}
	d, ok := digests[p.Mac.Digest.Algorithm.Algorithm.String()]
	if !ok || p.Mac.Iterations < 1 || p.Mac.Iterations > maxKDFIterations || len(p.Mac.Salt) == 0 {
		return nil, nil, errPKCS12 // no MAC, or one of PKCS #5's: nothing would tell a wrong password from a damaged file
	}
	m := hmac.New(d.new, pkcs12Key(d.new, d.block, bmpString(password), p.Mac.Salt, p.Mac.Iterations, d.new().Size()))
	m.Write(safe)
	if !hmac.Equal(m.Sum(nil), p.Mac.Digest.Digest) {
		return nil, nil, wrongPassword(password)
	}
	var infos []contentInfo
	if _, err := asn1.Unmarshal(safe, &infos); err != nil {
		return nil, nil, errPKCS12
	}
	var certs []*x509.Certificate
	var key []byte
	for _, ci := range infos {
		var content []byte
		switch {
		case ci.Type.Equal(oidData):
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &content); err != nil {
				return nil, nil, errPKCS12
			}
		case ci.Type.Equal(oidEncryptedData):
			var e encryptedData
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &e); err != nil {
				return nil, nil, errPKCS12
			}
			var err error
			if content, err = decryptPBES2(e.Info.Algorithm, e.Info.Content.Bytes, password); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, errPKCS12
		}
		var bags []safeBag
		if _, err := asn1.Unmarshal(content, &bags); err != nil {
			return nil, nil, errPKCS12
		}
		for _, b := range bags {
			switch {
			case b.ID.Equal(oidCertBag):
				var cb certBag
				if _, err := asn1.Unmarshal(b.Value.Bytes, &cb); err != nil || !cb.ID.Equal(oidX509Cert) {
					return nil, nil, errPKCS12
				}
				c, err := x509.ParseCertificate(cb.Data)
				if err != nil {
					return nil, nil, errPKCS12
				}
				certs = append(certs, c)
			case b.ID.Equal(oidKeyBag), b.ID.Equal(oidShroudedBag):
				var k any
				var err error
				if b.ID.Equal(oidKeyBag) {
					k, err = x509.ParsePKCS8PrivateKey(b.Value.Bytes)
				} else {
					var e encryptedKey
					var der []byte
					if _, err = asn1.Unmarshal(b.Value.Bytes, &e); err != nil {
						return nil, nil, errPKCS12
					}
					if der, err = decryptPBES2(e.Algorithm, e.Data, password); err != nil {
						return nil, nil, err
					}
					k, err = x509.ParsePKCS8PrivateKey(der)
				}
				if err != nil {
					return nil, nil, errPKCS12
				}
				if key, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
					return nil, nil, errPKCS12
				}
			}
		}
	}
	return certs, key, nil
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

func readPBES2(alg pkix.AlgorithmIdentifier) (p pbes2Params, k pbkdf2Params, err error) {
	if !alg.Algorithm.Equal(oidPBES2) {
		return p, k, errPKCS12
	}
	if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &p); err != nil || !p.KDF.Algorithm.Equal(oidPBKDF2) {
		return p, k, errPKCS12
	}
	if _, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &k); err != nil || k.Iterations < 1 || k.Iterations > maxKDFIterations {
		return p, k, errPKCS12
	}
	return p, k, nil
}

// checkIterations refuses a file that asks for too much work before x/crypto opens it: that one runs any number of iterations.
func checkIterations(data []byte) error {
	var p pfx
	var safe []byte
	var infos []contentInfo
	if _, err := asn1.Unmarshal(data, &p); err != nil || p.Mac.Iterations > maxKDFIterations {
		return errPKCS12
	}
	if _, err := asn1.Unmarshal(p.AuthSafe.Content.Bytes, &safe); err != nil {
		return errPKCS12
	}
	if _, err := asn1.Unmarshal(safe, &infos); err != nil {
		return errPKCS12
	}
	for _, ci := range infos {
		var algs []pkix.AlgorithmIdentifier
		var e encryptedData
		var content []byte
		var bags []safeBag
		if ci.Type.Equal(oidEncryptedData) {
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &e); err != nil {
				return errPKCS12
			}
			algs = append(algs, e.Info.Algorithm)
		} else if _, err := asn1.Unmarshal(ci.Content.Bytes, &content); err != nil {
			return errPKCS12
		} else if _, err := asn1.Unmarshal(content, &bags); err != nil {
			return errPKCS12
		}
		for _, b := range bags {
			var k encryptedKey
			if b.ID.Equal(oidShroudedBag) {
				if _, err := asn1.Unmarshal(b.Value.Bytes, &k); err != nil {
					return errPKCS12
				}
				algs = append(algs, k.Algorithm)
			}
		}
		for _, a := range algs {
			var old struct {
				Salt       []byte
				Iterations int
			}
			if a.Algorithm.Equal(oidPBES2) {
				continue // readPBES2 has the same limit
			}
			if _, err := asn1.Unmarshal(a.Parameters.FullBytes, &old); err != nil || old.Iterations > maxKDFIterations {
				return errPKCS12
			}
		}
	}
	return nil
}

func decryptPBES2(alg pkix.AlgorithmIdentifier, data []byte, password string) ([]byte, error) {
	p, k, err := readPBES2(alg)
	if err != nil {
		return nil, err
	}
	h := digests["1.3.14.3.2.26"]
	if len(k.PRF.Algorithm) > 0 {
		var ok bool
		if h, ok = digests[k.PRF.Algorithm.String()]; !ok {
			return nil, errPKCS12
		}
	}
	size, ok := aesKeySizes[p.Cipher.Algorithm.String()]
	var iv []byte
	if _, err := asn1.Unmarshal(p.Cipher.Parameters.FullBytes, &iv); !ok || err != nil || len(iv) != aes.BlockSize || len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errPKCS12
	}
	key, err := pbkdf2.Key(h.new, password, k.Salt, k.Iterations, size)
	if err != nil {
		return nil, errPKCS12
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, errPKCS12
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, data)
	n := int(out[len(out)-1])
	if n < 1 || n > aes.BlockSize || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errPKCS12
	}
	return out[:len(out)-n], nil
}

// bmpString is a password as PKCS #12's own key derivation takes it: UTF-16 with a zero at the end.
func bmpString(s string) []byte {
	var out []byte
	for _, u := range append(utf16.Encode([]rune(s)), 0) {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

// pkcs12Key derives the MAC's key (RFC 7292, appendix B.2, with ID 3).
func pkcs12Key(newHash func() hash.Hash, v int, password, salt []byte, iterations, size int) []byte {
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		out := make([]byte, v*((len(b)+v-1)/v))
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	in := append(fill(salt), fill(password)...)
	var out []byte
	for {
		h := newHash()
		h.Write(bytes.Repeat([]byte{3}, v))
		h.Write(in)
		a := h.Sum(nil)
		for range iterations - 1 {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		if out = append(out, a...); len(out) >= size {
			return out[:size]
		}
		b := fill(a)[:v]
		for j := 0; j < len(in); j += v { // each block of in becomes in + b + 1
			carry := 1
			for i := v - 1; i >= 0; i-- {
				carry += int(in[j+i]) + int(b[i])
				in[j+i] = byte(carry)
				carry >>= 8
			}
		}
	}
}
