package ikev1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"slices"
	"strings"

	"filippo.io/bigmod"
)

// The primes of RFC 2409 (1024) and RFC 3526.
const (
	modp1024 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
	modp1536 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"
	modp2048 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
	modp3072 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
	modp4096 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
)

type algorithm struct {
	name string
	id   uint16 // in phase 1
	esp  uint16 // in an ESP proposal: the transform of a cipher, the AUTH_ALG of a hash
	bits int    // an AES key's length
	aead bool
	weak bool

	new      func() hash.Hash
	icv      int // bytes of the hash an ESP packet carries
	keyBytes int
}

var ciphers = []algorithm{
	{name: "aes256", id: 7, esp: 12, bits: 256, keyBytes: 32},
	{name: "aes192", id: 7, esp: 12, bits: 192, keyBytes: 24},
	{name: "aes128", id: 7, esp: 12, bits: 128, keyBytes: 16},
	{name: "aes256gcm16", esp: 20, bits: 256, keyBytes: 32, aead: true},
	{name: "aes192gcm16", esp: 20, bits: 192, keyBytes: 24, aead: true},
	{name: "aes128gcm16", esp: 20, bits: 128, keyBytes: 16, aead: true},
	{name: "3des", id: 5, esp: 3, keyBytes: 24, weak: true},
}

var hashes = []algorithm{
	{name: "sha256", id: 4, esp: 5, new: sha256.New, icv: 16, keyBytes: 32},
	{name: "sha384", id: 5, esp: 6, new: sha512.New384, icv: 24, keyBytes: 48},
	{name: "sha512", id: 6, esp: 7, new: sha512.New, icv: 32, keyBytes: 64},
	{name: "sha1", id: 2, esp: 2, new: sha1.New, icv: 12, keyBytes: 20},
	{name: "md5", id: 1, esp: 1, new: md5.New, icv: 12, keyBytes: 16, weak: true},
}

var groups = []algorithm{
	{name: "modp2048", id: 14},
	{name: "ecp256", id: 19},
	{name: "ecp384", id: 20},
	{name: "ecp521", id: 21},
	{name: "modp3072", id: 15},
	{name: "modp4096", id: 16},
	{name: "modp1536", id: 5},
	{name: "modp1024", id: 2, weak: true},
}

// proposal is one set of algorithms: for phase 1 all three, for ESP the hash only without an AEAD cipher and the group only for perfect
// forward secrecy.
type proposal struct{ cipher, hash, group algorithm }

func (p proposal) String() string {
	var names []string
	for _, a := range []algorithm{p.cipher, p.hash, p.group} {
		if a.name != "" {
			names = append(names, a.name)
		}
	}
	return strings.Join(names, "-")
}

func find(list []algorithm, name string) (algorithm, bool) {
	i := slices.IndexFunc(list, func(a algorithm) bool { return a.name == name })
	if i < 0 {
		return algorithm{}, false
	}
	return list[i], true
}

var aliases = map[string]string{"aes": "aes128", "sha": "sha1", "aes128gcm": "aes128gcm16", "aes192gcm": "aes192gcm16", "aes256gcm": "aes256gcm16"}

// parseProposal reads "aes256-sha256-modp2048". Weak algorithms are refused unless weak is set.
func parseProposal(text string, ike, weak bool) (proposal, error) {
	var p proposal
	for w := range strings.SplitSeq(strings.ToLower(strings.TrimSpace(text)), "-") {
		if a, ok := aliases[w]; ok {
			w = a
		}
		placed := false
		for _, k := range []struct {
			list []algorithm
			into *algorithm
		}{{ciphers, &p.cipher}, {hashes, &p.hash}, {groups, &p.group}} {
			a, ok := find(k.list, w)
			if !ok {
				continue
			}
			if k.into.name != "" {
				return p, fmt.Errorf("%q: name one cipher, one hash and one group", text)
			}
			if a.weak && !weak {
				return p, fmt.Errorf("%q: %s is weak encryption, which this server doesn't allow", text, w)
			}
			*k.into, placed = a, true
		}
		if !placed {
			return p, fmt.Errorf("%q: the algorithm %q isn't supported", text, w)
		}
	}
	switch {
	case p.cipher.name == "":
		return p, fmt.Errorf("%q has no cipher", text)
	case p.cipher.aead && ike:
		return p, fmt.Errorf("%q: %s is only for ESP", text, p.cipher.name)
	case p.cipher.aead && p.hash.name != "":
		return p, fmt.Errorf("%q: %s needs no hash", text, p.cipher.name)
	case !p.cipher.aead && p.hash.name == "":
		return p, fmt.Errorf("%q has no hash", text)
	case ike && p.group.name == "":
		return p, fmt.Errorf("%q has no group", text)
	}
	return p, nil
}

func parseProposals(texts []string, defaults []string, ike, weak bool) ([]proposal, error) {
	if len(texts) == 0 {
		texts = defaults
	}
	if len(texts) > maxProposals {
		return nil, fmt.Errorf("at most %d proposals", maxProposals)
	}
	out := make([]proposal, len(texts))
	for i, t := range texts {
		var err error
		if out[i], err = parseProposal(t, ike, weak); err != nil {
			return nil, err
		}
	}
	return out, nil
}

const maxProposals = 32

func defaultIKE(weak bool) []string {
	names := []string{"modp2048", "modp1536"}
	if weak {
		names = append(names, "modp1024")
	}
	var out []string
	for _, g := range names {
		for _, c := range []string{"aes256-sha256-", "aes128-sha256-", "aes256-sha1-", "aes128-sha1-"} {
			out = append(out, c+g)
		}
		if weak {
			out = append(out, "3des-sha1-"+g, "aes256-md5-"+g, "aes128-md5-"+g, "3des-md5-"+g)
		}
	}
	return out
}

func defaultESP(weak bool) []string {
	out := []string{"aes256-sha256", "aes128-sha256", "aes256-sha1", "aes128-sha1", "aes256gcm16", "aes128gcm16"}
	if weak {
		out = append(out, "3des-sha1", "aes256-md5", "aes128-md5", "3des-md5")
	}
	return out
}

func newBlock(a algorithm, key []byte) (cipher.Block, error) {
	if a.name == "3des" {
		return des.NewTripleDESCipher(key)
	}
	return aes.NewCipher(key)
}

func prf(h algorithm, key []byte, data ...[]byte) []byte {
	m := hmac.New(h.new, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

func digest(h algorithm, data ...[]byte) []byte {
	m := h.new()
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// ---- Diffie-Hellman

type modp struct {
	prime   *big.Int
	modulus *bigmod.Modulus
	private int // bytes of the private value: twice the group's strength
}

func newMODP(hex string, private int) modp {
	p, _ := new(big.Int).SetString(hex, 16)
	m, err := bigmod.NewModulus(p.Bytes())
	if err != nil {
		panic(err) // a constant of this file
	}
	return modp{p, m, private}
}

var (
	modpGroups = map[uint16]modp{2: newMODP(modp1024, 32), 5: newMODP(modp1536, 32), 14: newMODP(modp2048, 48), 15: newMODP(modp3072, 48), 16: newMODP(modp4096, 64)}
	curves     = map[uint16]ecdh.Curve{19: ecdh.P256(), 20: ecdh.P384(), 21: ecdh.P521()}
)

// keyPair is our half of a key exchange.
type keyPair struct {
	group   uint16
	private []byte
	ec      *ecdh.PrivateKey
	public  []byte
}

func newKeyPair(group uint16) (*keyPair, error) {
	if c, ok := curves[group]; ok {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &keyPair{group: group, ec: k, public: k.PublicKey().Bytes()[1:]}, nil
	}
	g, ok := modpGroups[group]
	if !ok {
		return nil, fmt.Errorf("the group %d isn't supported", group)
	}
	private := make([]byte, g.private)
	rand.Read(private)
	private[0] |= 0x80
	two, err := bigmod.NewNat().SetBytes([]byte{2}, g.modulus)
	if err != nil {
		return nil, err
	}
	return &keyPair{group: group, private: private, public: bigmod.NewNat().Exp(two, private, g.modulus).Bytes(g.modulus)}, nil
}

var errPeerKey = errors.New("the server's key exchange value isn't valid")

func (k *keyPair) shared(peer []byte) ([]byte, error) {
	if k.ec != nil {
		p, err := curves[k.group].NewPublicKey(append([]byte{4}, peer...))
		if err != nil {
			return nil, errPeerKey
		}
		return k.ec.ECDH(p)
	}
	g := modpGroups[k.group]
	v := new(big.Int).SetBytes(peer)
	if len(peer) != g.modulus.Size() || v.Cmp(big.NewInt(2)) < 0 || v.Cmp(new(big.Int).Sub(g.prime, big.NewInt(2))) > 0 {
		return nil, errPeerKey
	}
	n, err := bigmod.NewNat().SetBytes(peer, g.modulus)
	if err != nil {
		return nil, errPeerKey
	}
	return bigmod.NewNat().Exp(n, k.private, g.modulus).Bytes(g.modulus), nil
}
