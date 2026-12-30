package files

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"testing"
)

// hideCisco writes a password the way Cisco's client does (the reverse of ciscoSecret).
func hideCisco(s string) string {
	seed := bytes.Repeat([]byte{0x42}, 20)
	pad := des.BlockSize - len(s)%des.BlockSize
	b := append([]byte(s), bytes.Repeat([]byte{byte(pad)}, pad)...)
	h := bytes.Clone(seed)
	h[19]++
	k1 := sha1.Sum(h)
	h[19] += 2
	k2 := sha1.Sum(h)
	c, _ := des.NewTripleDESCipher(append(k1[:], k2[:4]...))
	cipher.NewCBCEncrypter(c, seed[:8]).CryptBlocks(b, b)
	sum := sha1.Sum(b)
	return strings.ToUpper(hex.EncodeToString(append(append(seed, sum[:]...), b...)))
}

func TestCiscoSecret(t *testing.T) {
	// The value has two checksums of its own, so it can only come back whole.
	got, err := ciscoSecret("", "9196FE0075E359E6A2486905A1EFAE9A11D652B2C588EF3FBA15574237302B74C194EC7D0DD16645CB534D94CE85FEC4")
	if err != nil || got != "letmein" {
		t.Errorf("%q, %v", got, err)
	}
	for _, s := range []string{"a", "12345678", "a longer password"} {
		if got, err := ciscoSecret("", hideCisco(s)); err != nil || got != s {
			t.Errorf("%q came back as %q, %v", s, got, err)
		}
	}
	if _, err := ciscoSecret("", "00"); err == nil {
		t.Error("a damaged password is read")
	}
}
