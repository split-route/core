package ikev1

import (
	"bytes"
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// terminalError ends the client: another try would end the same way, or lock the account.
type terminalError struct{ error }

func (e terminalError) Unwrap() error { return e.error }

func terminal(format string, a ...any) error { return terminalError{fmt.Errorf(format, a...)} }

var (
	errTimeout    = errors.New("the server doesn't answer")
	errIgnored    = fmt.Errorf("%w", errTimeout) // not even the first message of Aggressive Mode
	errSilent     = errors.New("the server stopped answering at the pre-shared key: the key is wrong, or UDP port 4500 is blocked")
	errNoProposal = errors.New("the server accepts none of the offered encryption")
	errClosed     = errors.New("the server ended the session")
	errDead       = errors.New("the server stopped answering")
	errExpired    = errors.New("the session is due for new keys")
)

// Phase 1 attributes and the sign-in methods.
const (
	attrCipher, attrHash, attrMethod, attrGroup, attrLifeType, attrLife, attrKeyLength = 1, 2, 3, 4, 11, 12, 14

	methodPSK, methodRSA           = 1, 3
	methodXAuthPSK, methodXAuthRSA = 65001, 65005
)

// Phase 2 attributes.
const (
	espLifeType, espLife, espGroup, espMode, espAuth, espKeyLength = 1, 2, 3, 4, 5, 6

	modeUDPTunnel, modeUDPTunnelDraft = 3, 61443
)

// Mode Config and XAUTH.
const (
	cfgRequest, cfgReply, cfgSet, cfgAck = 1, 2, 3, 4

	cfgAddress, cfgNetmask, cfgDNS = 1, 2, 3
	cfgBanner, cfgDomain           = 28672, 28674
	cfgSplitDNS, cfgSplitInclude   = 28675, 28676

	xauthType, xauthUser, xauthPassword, xauthMessage, xauthDomain, xauthStatus = 16520, 16521, 16522, 16524, 16526, 16527
)

var (
	vendorNATT   = []byte{0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f}
	vendorNATT03 = []byte{0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f, 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56}
	vendorNATT02 = []byte{0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e, 0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f}
	vendorXAuth  = []byte{0x09, 0x00, 0x26, 0x89, 0xdf, 0xd6, 0xb7, 0x12}
	vendorDPD    = []byte{0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00}
	vendorUnity  = []byte{0x12, 0xf5, 0xf2, 0x8c, 0x45, 0x71, 0x68, 0xa9, 0x70, 0x2d, 0x9f, 0xe2, 0x74, 0xcc, 0x01, 0x00}
)

// session is one IKE security association with the server, and the ESP ones made under it. One goroutine drives it.
type session struct {
	c       *Client
	hurried bool // give up on an answer early
	t       *transport
	in      chan []byte
	ci      cookie
	cr      cookie
	p       proposal
	block   cipher.Block

	keyID, keyD, keyA []byte
	peerKE            []byte
	lastRaw           []byte // the server's last phase 1 message
	lastIV            []byte
	ivs               map[uint32][]byte
	replies           map[[32]byte][]byte // what each message was answered with, for one the server sends again
	replyOrder        [][32]byte

	natDraft  bool // the server speaks a draft of NAT traversal
	dpd       bool
	dpdSeq    uint32
	dpdWaits  int // probes with no answer
	lastHeard time.Time
	rekeyAt   time.Time

	config   Config
	current  *child
	children []*child
	pending  map[uint32]*pendingChild // Quick Modes the server started
	lost     bool                     // the server deleted the child in use
}

type pendingChild struct {
	child  *child
	verify []byte
}

func (s *session) sa() []transform {
	method := uint16(methodPSK)
	switch {
	case s.c.rsaKey != nil && s.c.o.XAuth:
		method = methodXAuthRSA
	case s.c.rsaKey != nil:
		method = methodRSA
	case s.c.o.XAuth:
		method = methodXAuthPSK
	}
	var out []transform
	for _, p := range s.c.offered() {
		attrs := []attribute{basic(attrCipher, p.cipher.id), basic(attrHash, p.hash.id), basic(attrMethod, method), basic(attrGroup, p.group.id)}
		if p.cipher.id == 7 {
			attrs = append(attrs, basic(attrKeyLength, uint16(p.cipher.bits)))
		}
		attrs = append(attrs, basic(attrLifeType, 1), attribute{kind: attrLife, value: seconds(s.c.o.IKELifetime)})
		out = append(out, transform{1, attrs})
	}
	return out
}

func seconds(d time.Duration) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(d/time.Second))
}

func attr(list []attribute, kind uint16) uint32 {
	for _, a := range list {
		if a.kind == kind {
			return a.number()
		}
	}
	return 0
}

// chosen finds the proposal the server picked among the ones it was offered: anything else, a weaker one above all, is refused.
func (s *session) chosen(body []byte) (proposal, error) {
	offers, err := parseSA(body)
	if err != nil {
		return proposal{}, err
	}
	if len(offers) != 1 || offers[0].protocol != protoISAKMP || len(offers[0].transforms) != 1 {
		return proposal{}, errMessage
	}
	got := offers[0].transforms[0].attrs
	list := s.sa()
	for i, p := range s.c.offered() {
		same := true
		for _, k := range []uint16{attrCipher, attrHash, attrMethod, attrGroup, attrKeyLength} {
			same = same && attr(list[i].attrs, k) == attr(got, k)
		}
		if same {
			life := s.c.o.IKELifetime
			if n := attr(got, attrLife); attr(got, attrLifeType) == 1 && n > 0 {
				life = min(life, time.Duration(n)*time.Second)
			}
			s.rekeyAt = time.Now().Add(life * 9 / 10)
			return p, nil
		}
	}
	return proposal{}, terminal("the server chose encryption it was not offered")
}

func (s *session) vendors() []payload {
	list := [][]byte{vendorNATT, vendorNATT03, vendorNATT02, vendorDPD, vendorUnity}
	if s.c.o.XAuth {
		list = append(list, vendorXAuth)
	}
	out := make([]payload, len(list))
	for i, v := range list {
		out[i] = payload{payloadVendor, v}
	}
	return out
}

func (s *session) readVendors(p payloads) error {
	rfc, draft := false, false
	for _, v := range p.all(payloadVendor) {
		switch {
		case bytes.Equal(v, vendorNATT):
			rfc = true
		case bytes.Equal(v, vendorNATT03), bytes.Equal(v, vendorNATT02):
			draft = true
		case len(v) == 16 && bytes.Equal(v[:14], vendorDPD[:14]):
			s.dpd = true
		}
	}
	if draft && !rfc {
		s.natDraft = true
	}
	if !rfc && !draft {
		return terminal("the server has NAT traversal off, and this app needs it (IPsec inside UDP port 4500)")
	}
	return nil
}

// natPayloads say where each side is. Ours is random on purpose, so the server sees a NAT and puts ESP inside UDP: the app has no raw
// socket to take it from.
func (s *session) natPayloads(h algorithm) []payload {
	kind := byte(payloadNATD)
	if s.natDraft {
		kind = payloadNATDraft
	}
	remote := s.t.remote
	there := digest(h, s.ci[:], s.cr[:], remote.Addr().AsSlice(), binary.BigEndian.AppendUint16(nil, remote.Port()))
	here := make([]byte, len(there))
	rand.Read(here)
	return []payload{{kind, there}, {kind, here}}
}

func (s *session) identity() []byte {
	id := func(kind byte, value []byte) []byte { return append([]byte{kind, 0, 0, 0}, value...) }
	switch {
	case s.c.o.Group != "":
		return id(11, []byte(s.c.o.Group))
	case s.c.o.LocalID != "":
		if a, err := netip.ParseAddr(s.c.o.LocalID); err == nil && a.Is4() {
			return id(1, a.AsSlice())
		}
		if strings.Contains(s.c.o.LocalID, "@") {
			return id(3, []byte(s.c.o.LocalID))
		}
		return id(2, []byte(s.c.o.LocalID))
	case s.c.rsaKey != nil:
		return id(9, s.c.certs[0].RawSubject)
	}
	addr := netip.IPv4Unspecified()
	if a, ok := s.t.ike.LocalAddr().(*net.UDPAddr); ok && a.AddrPort().Addr().Unmap().Is4() {
		addr = a.AddrPort().Addr().Unmap()
	}
	return id(1, addr.AsSlice())
}

// phase1 makes the IKE security association.
func (s *session) phase1(ctx context.Context) error {
	rand.Read(s.ci[:])
	saList := s.sa()
	sa := encodeSA(protoISAKMP, nil, saList)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	id := s.identity()
	certReq := payload{payloadCertReq, []byte{4}}
	if s.c.aggressive() {
		k, err := newKeyPair(s.c.offered()[0].group.id)
		if err != nil {
			return err
		}
		first := []payload{{payloadSA, sa}, {payloadKE, k.public}, {payloadNonce, nonce}, {payloadID, id}}
		if s.c.rsaKey != nil {
			first = append(first, certReq)
		}
		s.hurried = s.c.hurried()
		r, err := s.exchange1(ctx, exchangeAggressive, append(first, s.vendors()...), false)
		s.hurried = false
		if errors.Is(err, errTimeout) {
			return errIgnored
		}
		if err != nil {
			return err
		}
		if err := s.readVendors(r); err != nil {
			return err
		}
		if s.p, err = s.accept(r); err != nil {
			return err
		}
		hashI, hashR, err := s.keys(r, k, nonce, sa, id)
		if err != nil {
			return err
		}
		if err := s.verify(r, hashR); err != nil {
			return err
		}
		if err := s.t.float(); err != nil {
			return err
		}
		last := append(s.proof(hashI), s.natPayloads(s.p.hash)...)
		b := s.seal(message{exchange: exchangeAggressive}, append(last, s.initialContact()), true)
		s.remember(s.lastRaw, b) // nothing confirms it: the server repeats its own when this one is lost
		return s.t.sendIKE(b)
	}
	r, err := s.exchange1(ctx, exchangeMain, append([]payload{{payloadSA, sa}}, s.vendors()...), false)
	if err != nil {
		return err
	}
	if err := s.readVendors(r); err != nil {
		return err
	}
	if s.p, err = s.accept(r); err != nil {
		return err
	}
	k, err := newKeyPair(s.p.group.id)
	if err != nil {
		return err
	}
	second := []payload{{payloadKE, k.public}, {payloadNonce, nonce}}
	if s.c.rsaKey != nil {
		second = append(second, certReq)
	}
	if r, err = s.exchange1(ctx, exchangeMain, append(second, s.natPayloads(s.p.hash)...), false); err != nil {
		return err
	}
	_ = s.readVendors(r) // Cisco says that it has dead peer detection here
	hashI, _, err := s.keys(r, k, nonce, sa, id)
	if err != nil {
		return err
	}
	if err := s.t.float(); err != nil {
		return err
	}
	if r, err = s.exchange1(ctx, exchangeMain, append(append([]payload{{payloadID, id}}, s.proof(hashI)...), s.initialContact()), true); err != nil {
		if errors.Is(err, errTimeout) && s.c.rsaKey == nil {
			return errSilent
		}
		return err
	}
	idR, ok := r.get(payloadID)
	if !ok {
		return errMessage
	}
	return s.verify(r, s.hashR(k, idR, sa))
}

func (s *session) accept(r payloads) (proposal, error) {
	body, ok := r.get(payloadSA)
	if !ok {
		return proposal{}, errMessage
	}
	return s.chosen(body)
}

// keys derives the phase 1 keys (RFC 2409, section 5) from the server's key exchange and nonce. hashR is nil in Main Mode, where the server
// has not said who it is yet.
func (s *session) keys(r payloads, k *keyPair, nonce, sa, id []byte) (hashI, hashR []byte, err error) {
	peer, ok1 := r.get(payloadKE)
	nonceR, ok2 := r.get(payloadNonce)
	if !ok1 || !ok2 || len(nonceR) < 8 || len(nonceR) > 256 {
		return nil, nil, errMessage
	}
	secret, err := k.shared(peer)
	if err != nil {
		return nil, nil, err
	}
	h := s.p.hash
	nonces := slices.Concat(nonce, nonceR)
	if s.c.rsaKey != nil {
		s.keyID = prf(h, nonces, secret)
	} else {
		s.keyID = prf(h, []byte(s.c.o.PreSharedKey), nonces)
	}
	s.keyD = prf(h, s.keyID, secret, s.ci[:], s.cr[:], []byte{0})
	s.keyA = prf(h, s.keyID, s.keyD, secret, s.ci[:], s.cr[:], []byte{1})
	e := prf(h, s.keyID, s.keyA, secret, s.ci[:], s.cr[:], []byte{2})
	if len(e) < s.p.cipher.keyBytes { // appendix B
		seed := e
		k := prf(h, seed, []byte{0})
		for e = slices.Clone(k); len(e) < s.p.cipher.keyBytes; e = append(e, k...) {
			k = prf(h, seed, k)
		}
	}
	if s.block, err = newBlock(s.p.cipher, e[:s.p.cipher.keyBytes]); err != nil {
		return nil, nil, err
	}
	s.lastIV = digest(h, k.public, peer)[:s.block.BlockSize()]
	s.peerKE = peer
	hashI = prf(h, s.keyID, k.public, peer, s.ci[:], s.cr[:], sa, id)
	if idR, ok := r.get(payloadID); ok {
		hashR = s.hashR(k, idR, sa)
	}
	return hashI, hashR, nil
}

func (s *session) hashR(k *keyPair, idR, sa []byte) []byte {
	return prf(s.p.hash, s.keyID, s.peerKE, k.public, s.cr[:], s.ci[:], sa, idR)
}

// proof is what we sign in to phase 1 with.
func (s *session) proof(hashI []byte) []payload {
	if s.c.rsaKey == nil {
		return []payload{{payloadHash, hashI}}
	}
	var out []payload
	for _, c := range s.c.certs {
		out = append(out, payload{payloadCert, append([]byte{4}, c.Raw...)})
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.c.rsaKey, crypto.Hash(0), hashI)
	if err != nil {
		return nil // only a key too small for the hash, which newClient refuses
	}
	return append(out, payload{payloadSig, sig})
}

func (s *session) initialContact() payload {
	return payload{payloadNotify, notification{protocol: protoISAKMP, kind: notifyInitialContact, spi: s.spi()}.encode()}
}

func (s *session) spi() []byte { return slices.Concat(s.ci[:], s.cr[:]) }

// verify checks that the server is the one it says: it knows the pre-shared key, or has a trusted certificate with the right name.
func (s *session) verify(r payloads, want []byte) error {
	id, ok := r.get(payloadID)
	if !ok || len(id) < 4 {
		return errMessage
	}
	if s.c.rsaKey == nil {
		got, ok := r.get(payloadHash)
		if !ok || !hmac.Equal(got, want) {
			return terminal("the pre-shared key is not the server's")
		}
		if want := s.c.o.RemoteID; want != "" && !strings.EqualFold(want, identityText(id)) {
			return terminal("the server calls itself %q, not %q", identityText(id), want)
		}
		return nil
	}
	sig, ok := r.get(payloadSig)
	if !ok {
		return errMessage
	}
	var certs []*x509.Certificate
	for _, b := range r.all(payloadCert) {
		if len(b) > 1 && b[0] == 4 {
			if c, err := x509.ParseCertificate(b[1:]); err == nil {
				certs = append(certs, c)
			}
		}
	}
	if len(certs) == 0 {
		return terminal("the server sent no certificate")
	}
	o := x509.VerifyOptions{Roots: s.c.roots, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	for _, c := range certs[1:] {
		o.Intermediates.AddCert(c)
	}
	leaf := certs[0]
	if _, err := leaf.Verify(o); err != nil {
		return terminal("the server's certificate is not trusted: %w", err)
	}
	name := s.c.o.RemoteID
	if name == "" {
		name = s.c.o.Server
	}
	if err := leaf.VerifyHostname(name); err != nil {
		// Old servers have their name in the subject only.
		old := len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) == 0 && strings.EqualFold(leaf.Subject.CommonName, name)
		if !old {
			return terminal("the server's certificate is for another name: %w", err)
		}
	}
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		return terminal("the server's certificate has no RSA key")
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.Hash(0), want, sig); err != nil {
		return terminal("the server's signature is not valid")
	}
	return nil
}

func identityText(id []byte) string {
	if id[0] == 1 && len(id) == 8 {
		return netip.AddrFrom4([4]byte(id[4:])).String()
	}
	return string(id[4:])
}

// ---- sending and receiving

func (s *session) seal(m message, list []payload, protect bool) []byte {
	m.ci, m.cr = s.ci, s.cr
	m.next, m.body = encodePayloads(list)
	if protect {
		size := s.block.BlockSize()
		m.flags |= flagEncrypted
		m.body = append(m.body, make([]byte, (size-len(m.body)%size)%size)...)
		iv := s.iv(m.id)
		cipher.NewCBCEncrypter(s.block, iv).CryptBlocks(m.body, m.body)
		s.setIV(m.id, m.body)
	}
	return m.encode()
}

// iv is the vector the next message of an exchange starts with: the last block of the one before.
func (s *session) iv(id uint32) []byte {
	if id == 0 {
		return s.lastIV
	}
	if iv, ok := s.ivs[id]; ok {
		return iv
	}
	return digest(s.p.hash, s.lastIV, binary.BigEndian.AppendUint32(nil, id))[:s.block.BlockSize()]
}

func (s *session) setIV(id uint32, ciphertext []byte) {
	iv := slices.Clone(ciphertext[len(ciphertext)-s.block.BlockSize():])
	if id == 0 {
		s.lastIV = iv
		return
	}
	if len(s.ivs) > 256 {
		clear(s.ivs) // only exchanges long over: the ones in use are a handful
	}
	s.ivs[id] = iv
}

// decrypt reads a protected message. Its vector is kept only when keep says the message is right, or a forged one would break the exchange.
func (s *session) decrypt(m message, keep func(payloads) bool) (payloads, error) {
	size := s.block.BlockSize()
	if len(m.body) == 0 || len(m.body)%size != 0 {
		return payloads{}, errMessage
	}
	plain := make([]byte, len(m.body))
	cipher.NewCBCDecrypter(s.block, s.iv(m.id)).CryptBlocks(plain, m.body)
	p, err := parsePayloads(m.next, plain)
	if err != nil || len(p.list) == 0 || !keep(p) {
		return payloads{}, errMessage
	}
	s.setIV(m.id, m.body)
	return p, nil
}

// authentic checks the hash of a phase 2 message.
func (s *session) authentic(p payloads, id uint32, before ...[]byte) bool {
	got, rest, ok := p.hashed()
	data := append([][]byte{binary.BigEndian.AppendUint32(nil, id)}, before...)
	return ok && hmac.Equal(got, prf(s.p.hash, s.keyA, append(data, rest)...))
}

// protected is a phase 2 message with its hash in front.
func (s *session) protected(exchange byte, id uint32, list []payload, before ...[]byte) []byte {
	_, rest := encodePayloads(list)
	data := append([][]byte{binary.BigEndian.AppendUint32(nil, id)}, before...)
	h := payload{payloadHash, prf(s.p.hash, s.keyA, append(data, rest)...)}
	b := s.seal(message{exchange: exchange, id: id}, append([]payload{h}, list...), true)
	return b
}

func newMessageID() uint32 {
	var b [4]byte
	for {
		rand.Read(b[:])
		if n := binary.BigEndian.Uint32(b[:]); n != 0 {
			return n
		}
	}
}

// The waits between sending a message again.
var retransmits = []time.Duration{2 * time.Second, 3 * time.Second, 5 * time.Second, 8 * time.Second}

// exchange1 sends a phase 1 message and waits for the answer.
func (s *session) exchange1(ctx context.Context, exchange byte, list []payload, protect bool) (payloads, error) {
	b := s.seal(message{exchange: exchange}, list, protect)
	var out payloads
	err := s.wait(ctx, b, func(m message, raw []byte) (bool, error) {
		if m.exchange == exchangeInfo && m.flags&flagEncrypted == 0 {
			// Not authenticated, and it can't be: it only ends this try, which a forged packet could do in other ways too.
			if p, err := parsePayloads(m.next, m.body); err == nil {
				if n, ok := p.get(payloadNotify); ok {
					return false, refusal(n)
				}
			}
			return false, nil
		}
		if m.exchange != exchange || m.id != 0 || (m.flags&flagEncrypted != 0) != protect || m.cr == (cookie{}) {
			return false, nil
		}
		var err error
		if protect {
			out, err = s.decrypt(m, func(p payloads) bool { _, ok := p.get(payloadID); return ok })
		} else {
			out, err = parsePayloads(m.next, m.body)
		}
		if err != nil {
			return false, nil
		}
		s.cr = m.cr
		s.lastRaw = raw
		s.remember(raw, nil)
		return true, nil
	})
	return out, err
}

// refusal is the error a notification stands for, or nil for one that is only news.
func refusal(body []byte) error {
	n, err := parseNotification(body)
	if err != nil || n.kind > notifyMaxError {
		return nil
	}
	if n.kind == notifyNoProposal {
		return errNoProposal
	}
	name, ok := notifyNames[n.kind]
	if !ok {
		name = fmt.Sprintf("error %d", n.kind)
	}
	return fmt.Errorf("the server refused the connection: %s", name)
}

// remember keeps what a message was answered with: the server sends one again when the answer was lost, and must get the same.
func (s *session) remember(raw, reply []byte) {
	key := sha256.Sum256(raw)
	if _, ok := s.replies[key]; !ok {
		s.replyOrder = append(s.replyOrder, key)
	}
	s.replies[key] = reply
	if len(s.replyOrder) > 64 {
		delete(s.replies, s.replyOrder[0])
		s.replyOrder = s.replyOrder[1:]
	}
}

// receive reads one raw message of this session, answering repeated ones by itself.
func (s *session) receive(raw []byte) (message, bool) {
	m, err := parseMessage(raw)
	if err != nil || m.ci != s.ci || s.cr != (cookie{}) && m.cr != s.cr && m.cr != (cookie{}) {
		return m, false
	}
	if reply, ok := s.replies[sha256.Sum256(raw)]; ok {
		if reply != nil {
			_ = s.t.sendIKE(reply)
		}
		return m, false
	}
	return m, true
}

// wait sends packet, again and again, until accept takes an answer. With no packet it only waits.
func (s *session) wait(ctx context.Context, packet []byte, accept func(m message, raw []byte) (bool, error)) error {
	times := retransmits
	if s.hurried {
		times = times[:2]
	}
	for _, d := range times {
		if packet != nil {
			if err := s.t.sendIKE(packet); err != nil {
				return err
			}
		}
		timer := time.NewTimer(d)
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-s.t.failed:
				timer.Stop()
				return s.t.err()
			case <-timer.C:
				waiting = false
			case raw := <-s.in:
				m, ok := s.receive(raw)
				if !ok {
					continue
				}
				done, err := accept(m, raw)
				if done || err != nil {
					timer.Stop()
					return err
				}
			}
		}
	}
	return errTimeout
}

// ---- XAUTH and Mode Config

type transaction struct {
	message uint32
	kind    byte
	id      uint16
	attrs   []attribute
	raw     []byte
}

func (s *session) readTransaction(m message, raw []byte) (transaction, bool) {
	if m.exchange != exchangeTransaction || m.flags&flagEncrypted == 0 || m.id == 0 {
		return transaction{}, false
	}
	p, err := s.decrypt(m, func(p payloads) bool { return s.authentic(p, m.id) })
	if err != nil {
		return transaction{}, false
	}
	body, ok := p.get(payloadAttr)
	if !ok || len(body) < 4 {
		return transaction{}, false
	}
	attrs, err := parseAttributes(body[4:])
	if err != nil {
		return transaction{}, false
	}
	return transaction{m.id, body[0], binary.BigEndian.Uint16(body[2:]), attrs, raw}, true
}

func (s *session) transactionPacket(id uint32, kind byte, ident uint16, attrs []attribute) []byte {
	body := encodeAttributes(binary.BigEndian.AppendUint16([]byte{kind, 0}, ident), attrs)
	return s.protected(exchangeTransaction, id, []payload{{payloadAttr, body}})
}

func (s *session) reply(t transaction, kind byte, attrs []attribute) error {
	b := s.transactionPacket(t.message, kind, t.id, attrs)
	s.remember(t.raw, b)
	return s.t.sendIKE(b)
}

func has(attrs []attribute, kind uint16) (attribute, bool) {
	i := slices.IndexFunc(attrs, func(a attribute) bool { return a.kind == kind })
	if i < 0 {
		return attribute{}, false
	}
	return attrs[i], true
}

// xauth answers the server's questions for the user name and password, once: a second try with a refused password could lock the account.
// "authentication failed" is what the app takes for a refused sign-in.
func (s *session) xauth(ctx context.Context) error {
	answered := false
	return s.wait(ctx, nil, func(m message, raw []byte) (bool, error) {
		t, ok := s.readTransaction(m, raw)
		if !ok {
			return false, s.dispatch(m, raw)
		}
		if st, ok := has(t.attrs, xauthStatus); ok && t.kind == cfgSet {
			if err := s.reply(t, cfgAck, []attribute{basic(xauthStatus, 0)}); err != nil {
				return false, err
			}
			if st.number() != 1 {
				return false, terminal("XAUTH authentication failed")
			}
			return true, nil
		}
		if t.kind != cfgRequest {
			return false, nil
		}
		if answered {
			return false, terminal("XAUTH authentication failed: the server asks again")
		}
		if a, ok := has(t.attrs, xauthType); ok && a.number() != 0 {
			return false, terminal("the server asks for a sign-in this app doesn't have (XAUTH type %d)", a.number())
		}
		var out []attribute
		for _, a := range t.attrs {
			switch a.kind {
			case xauthType:
				out = append(out, basic(xauthType, 0))
			case xauthUser:
				out = append(out, attribute{kind: xauthUser, value: []byte(s.c.o.Username)})
			case xauthPassword:
				out = append(out, attribute{kind: xauthPassword, value: []byte(s.c.o.Password)})
			case xauthDomain:
				out = append(out, attribute{kind: xauthDomain})
			case xauthMessage:
			default:
				return false, terminal("the server asks for more than a user name and a password, such as a one-time code")
			}
		}
		if len(out) == 0 {
			return false, nil
		}
		if s.c.o.Username == "" {
			return false, terminal("XAUTH authentication failed: the server asks for a user name")
		}
		answered = true
		return false, s.reply(t, cfgReply, out)
	})
}

// modeConfig asks for the address, the resolvers and the networks. Some servers send them unasked instead.
func (s *session) modeConfig(ctx context.Context) error {
	id, ident := newMessageID(), uint16(newMessageID())
	var ask []attribute
	for _, k := range []uint16{cfgAddress, cfgNetmask, cfgDNS, cfgBanner, cfgDomain, cfgSplitDNS, cfgSplitInclude} {
		ask = append(ask, attribute{kind: k})
	}
	var c Config
	err := s.wait(ctx, s.transactionPacket(id, cfgRequest, ident, ask), func(m message, raw []byte) (bool, error) {
		t, ok := s.readTransaction(m, raw)
		if !ok {
			return false, s.dispatch(m, raw)
		}
		if t.kind == cfgSet {
			var ack []attribute
			for _, a := range t.attrs {
				ack = append(ack, attribute{kind: a.kind})
			}
			if err := s.reply(t, cfgAck, ack); err != nil {
				return false, err
			}
		} else if t.kind != cfgReply || t.message != id {
			return false, nil
		}
		var err error
		c, err = readConfig(t.attrs)
		if t.kind == cfgSet && err != nil {
			return false, nil // a banner or a status, not the address
		}
		return err == nil, err
	})
	s.config = c
	return err
}

func readConfig(attrs []attribute) (Config, error) {
	var c Config
	for _, a := range attrs {
		switch a.kind {
		case cfgAddress:
			if len(a.value) == 4 {
				c.Address = netip.AddrFrom4([4]byte(a.value))
			}
		case cfgDNS:
			if len(a.value) == 4 && len(c.DNS) < 8 {
				if d := netip.AddrFrom4([4]byte(a.value)); !d.IsUnspecified() && !slices.Contains(c.DNS, d) {
					c.DNS = append(c.DNS, d)
				}
			}
		case cfgSplitDNS:
			for _, d := range strings.FieldsFunc(string(a.value), func(r rune) bool { return r == ',' || r == ' ' || r == 0 }) {
				if len(c.Domains) < 256 {
					c.Domains = append(c.Domains, d)
				}
			}
		case cfgSplitInclude: // an address, a mask, and a protocol and ports nobody sets
			for b := a.value; len(b) >= 14 && len(c.Routes) < 4096; b = b[14:] {
				ones, bits := net.IPMask(b[4:8]).Size()
				if bits == 32 {
					c.Routes = append(c.Routes, netip.PrefixFrom(netip.AddrFrom4([4]byte(b[:4])), ones).Masked())
				}
			}
		}
	}
	if !c.Address.IsValid() || c.Address.IsUnspecified() || c.Address.IsMulticast() || c.Address.IsLoopback() {
		return c, errors.New("the server gave no address")
	}
	return c, nil
}

// ---- Quick Mode

func (s *session) espTransforms(group uint16) []transform {
	mode := uint16(modeUDPTunnel)
	if s.natDraft {
		mode = modeUDPTunnelDraft
	}
	var out []transform
	for _, p := range s.c.esp {
		if p.group.id != group {
			continue
		}
		attrs := []attribute{basic(espLifeType, 1), {kind: espLife, value: seconds(s.c.o.ChildLifetime)}, basic(espMode, mode)}
		if p.hash.name != "" {
			attrs = append(attrs, basic(espAuth, p.hash.esp))
		}
		if p.cipher.bits != 0 {
			attrs = append(attrs, basic(espKeyLength, uint16(p.cipher.bits)))
		}
		if group != 0 {
			attrs = append(attrs, basic(espGroup, group))
		}
		out = append(out, transform{byte(p.cipher.esp), attrs})
	}
	return out
}

func (s *session) matchESP(t transform) (proposal, bool) {
	mode := attr(t.attrs, espMode)
	if mode != modeUDPTunnel && mode != modeUDPTunnelDraft {
		return proposal{}, false
	}
	for _, p := range s.c.esp {
		if uint16(t.id) == p.cipher.esp && attr(t.attrs, espKeyLength) == uint32(p.cipher.bits) && attr(t.attrs, espAuth) == uint32(p.hash.esp) && attr(t.attrs, espGroup) == uint32(p.group.id) {
			return p, true
		}
	}
	return proposal{}, false
}

func newSPI() uint32 {
	for {
		if n := newMessageID(); n > 255 { // the first 255 are reserved
			return n
		}
	}
}

func (s *session) selectors() (here, there []byte) {
	here = append([]byte{1, 0, 0, 0}, s.config.Address.AsSlice()...)
	return here, append([]byte{4, 0, 0, 0}, make([]byte, 8)...) // everything: which traffic comes here is the app's to say
}

// newChild derives the keys of a Quick Mode (RFC 2409, section 5.5).
func (s *session) newChild(p proposal, life time.Duration, spiIn, spiOut, secret, nonces []byte) (*child, error) {
	material := func(spi []byte) []byte {
		n := espKeyBytes(p)
		var out, k []byte
		for len(out) < n {
			k = prf(s.p.hash, s.keyD, k, secret, []byte{protoESP}, spi, nonces)
			out = append(out, k...)
		}
		return out[:n]
	}
	c := &child{name: p.String()}
	now := time.Now()
	c.rekeyAt, c.expires = now.Add(life*85/100), now.Add(life)
	var err error
	if c.in, err = newDirection(p, binary.BigEndian.Uint32(spiIn), material(spiIn)); err != nil {
		return nil, err
	}
	c.out, err = newDirection(p, binary.BigEndian.Uint32(spiOut), material(spiOut))
	return c, err
}

// childLife is how long a child lives: the shorter of what we offered and what the server said, in the transform or a notification.
func (s *session) childLife(attrs []attribute, p payloads) time.Duration {
	life := s.c.o.ChildLifetime
	shorten := func(list []attribute) {
		for i, a := range list { // a life type, then its value; kilobytes have a pair of their own
			if a.kind == espLifeType && a.number() == 1 && i+1 < len(list) && list[i+1].kind == espLife {
				if n := list[i+1].number(); n >= 60 {
					life = min(life, time.Duration(n)*time.Second)
				}
			}
		}
	}
	shorten(attrs)
	for _, b := range p.all(payloadNotify) {
		if n, err := parseNotification(b); err == nil && n.kind == notifyLifetime && n.protocol == protoESP {
			if list, err := parseAttributes(n.data); err == nil {
				shorten(list)
			}
		}
	}
	return life
}

// quick makes a pair of ESP security associations and puts them to use.
func (s *session) quick(ctx context.Context) error {
	id, spi := newMessageID(), binary.BigEndian.AppendUint32(nil, newSPI())
	nonce := make([]byte, 32)
	rand.Read(nonce)
	group := s.c.esp[0].group.id // one message has one key exchange, so all its proposals share a group
	list := []payload{{payloadSA, encodeSA(protoESP, spi, s.espTransforms(group))}, {payloadNonce, nonce}}
	var k *keyPair
	if group != 0 {
		var err error
		if k, err = newKeyPair(group); err != nil {
			return err
		}
		list = append(list, payload{payloadKE, k.public})
	}
	here, there := s.selectors()
	list = append(list, payload{payloadID, here}, payload{payloadID, there})
	var r payloads
	var answer []byte
	err := s.wait(ctx, s.protected(exchangeQuick, id, list), func(m message, raw []byte) (bool, error) {
		if m.exchange != exchangeQuick || m.id != id || m.flags&flagEncrypted == 0 {
			return false, s.dispatch(m, raw)
		}
		p, err := s.decrypt(m, func(p payloads) bool { return s.authentic(p, id, nonce) })
		if err != nil {
			return false, nil
		}
		r, answer = p, raw
		return true, nil
	})
	if err != nil {
		return err
	}
	saR, ok1 := r.get(payloadSA)
	nonceR, ok2 := r.get(payloadNonce)
	if !ok1 || !ok2 || len(nonceR) < 8 || len(nonceR) > 256 {
		return errMessage
	}
	offers, err := parseSA(saR)
	if err != nil || len(offers) != 1 || offers[0].protocol != protoESP || len(offers[0].spi) != 4 || len(offers[0].transforms) != 1 {
		return errMessage
	}
	p, ok := s.matchESP(offers[0].transforms[0])
	if !ok || p.group.id != group {
		return terminal("the server chose encryption it was not offered")
	}
	var secret []byte
	if k != nil {
		ke, ok := r.get(payloadKE)
		if !ok {
			return errMessage
		}
		if secret, err = k.shared(ke); err != nil {
			return err
		}
	}
	nonces := slices.Concat(nonce, nonceR)
	c, err := s.newChild(p, s.childLife(offers[0].transforms[0].attrs, r), spi, offers[0].spi, secret, nonces)
	if err != nil {
		return err
	}
	last := s.seal(message{exchange: exchangeQuick, id: id}, []payload{{payloadHash, prf(s.p.hash, s.keyA, []byte{0}, binary.BigEndian.AppendUint32(nil, id), nonces)}}, true)
	s.remember(answer, last)
	s.install(c)
	return s.t.sendIKE(last)
}

func (s *session) install(c *child) {
	now := time.Now()
	for _, old := range s.children {
		if old.retireAt.IsZero() {
			old.retireAt = now.Add(30 * time.Second) // what is on its way still opens
		}
	}
	s.children = append(s.children, c)
	s.current, s.lost = c, false
	s.t.setChildren(s.children, c)
}

// answerQuick takes part in a Quick Mode the server started, to renew the keys.
func (s *session) answerQuick(m message, raw []byte) error {
	if w, ok := s.pending[m.id]; ok {
		if _, err := s.decrypt(m, func(p payloads) bool { h, ok := p.get(payloadHash); return ok && hmac.Equal(h, w.verify) }); err != nil {
			return nil
		}
		s.remember(raw, nil)
		delete(s.pending, m.id)
		s.install(w.child)
		return nil
	}
	p, err := s.decrypt(m, func(p payloads) bool { return s.authentic(p, m.id) })
	if err != nil || !s.config.Address.IsValid() || len(s.pending) >= 8 {
		return nil
	}
	sa, ok1 := p.get(payloadSA)
	nonce, ok2 := p.get(payloadNonce)
	ids := p.all(payloadID)
	offers, err := parseSA(sa)
	if !ok1 || !ok2 || err != nil || len(nonce) < 8 || len(nonce) > 256 {
		return nil
	}
	here, _ := s.selectors()
	if len(ids) == 2 && !bytes.Equal(ids[1], here) && !(ids[1][0] == 4 && bytes.Equal(ids[1][4:], make([]byte, 8))) {
		return nil // for an address that is not ours
	}
	for _, o := range offers {
		if o.protocol != protoESP || len(o.spi) != 4 {
			continue
		}
		for _, t := range o.transforms {
			c, ok := s.matchESP(t)
			if !ok {
				continue
			}
			nonceR := make([]byte, 32)
			rand.Read(nonceR)
			spi := binary.BigEndian.AppendUint32(nil, newSPI())
			list := []payload{{payloadSA, encodeSA(protoESP, spi, []transform{t})}, {payloadNonce, nonceR}}
			var secret []byte
			if c.group.id != 0 {
				ke, ok := p.get(payloadKE)
				if !ok {
					return nil
				}
				k, err := newKeyPair(c.group.id)
				if err != nil {
					return nil
				}
				if secret, err = k.shared(ke); err != nil {
					return nil
				}
				list = append(list, payload{payloadKE, k.public})
			}
			for _, id := range ids {
				list = append(list, payload{payloadID, id})
			}
			nonces := slices.Concat(nonce, nonceR)
			ch, err := s.newChild(c, s.childLife(t.attrs, p), spi, o.spi, secret, nonces)
			if err != nil {
				return nil
			}
			reply := s.protected(exchangeQuick, m.id, list, nonce)
			s.remember(raw, reply)
			s.pending[m.id] = &pendingChild{ch, prf(s.p.hash, s.keyA, []byte{0}, binary.BigEndian.AppendUint32(nil, m.id), nonces)}
			s.children = append(s.children, ch) // it may use the new keys before its last message is here
			s.t.setChildren(s.children, s.current)
			return s.t.sendIKE(reply)
		}
	}
	return nil
}

// dispatch handles a message no exchange waits for.
func (s *session) dispatch(m message, raw []byte) error {
	if m.flags&flagEncrypted == 0 || m.id == 0 {
		return nil
	}
	switch m.exchange {
	case exchangeQuick:
		return s.answerQuick(m, raw)
	case exchangeTransaction:
		if t, ok := s.readTransaction(m, raw); ok && t.kind == cfgSet {
			return s.reply(t, cfgAck, nil)
		}
	case exchangeInfo:
		p, err := s.decrypt(m, func(p payloads) bool { return s.authentic(p, m.id) })
		if err != nil {
			return nil
		}
		s.remember(raw, nil)
		s.lastHeard = time.Now()
		return s.informational(p)
	}
	return nil
}

func (s *session) informational(p payloads) error {
	for _, b := range p.all(payloadNotify) {
		n, err := parseNotification(b)
		if err != nil {
			continue
		}
		switch n.kind {
		case notifyDPD:
			ack := notification{protocol: protoISAKMP, kind: notifyDPDAck, spi: s.spi(), data: n.data}
			if err := s.inform(payload{payloadNotify, ack.encode()}); err != nil {
				return err
			}
		case notifyDPDAck:
			s.dpdWaits = 0
		default:
			if err := refusal(b); err != nil && s.current == nil {
				return err
			}
		}
	}
	for _, b := range p.all(payloadDelete) {
		protocol, spis, err := parseDelete(b)
		if err != nil {
			continue
		}
		if protocol == protoISAKMP {
			return errClosed
		}
		for _, spi := range spis {
			if protocol == protoESP && len(spi) == 4 {
				s.drop(binary.BigEndian.Uint32(spi))
			}
		}
	}
	return nil
}

// drop forgets the child whose packets the server no longer takes.
func (s *session) drop(spiOut uint32) {
	s.children = slices.DeleteFunc(s.children, func(c *child) bool { return c.out.spi == spiOut })
	if s.current != nil && s.current.out.spi == spiOut {
		s.current, s.lost = nil, true
	}
	s.t.setChildren(s.children, s.current)
}

func (s *session) inform(p payload) error {
	return s.t.sendIKE(s.protected(exchangeInfo, newMessageID(), []payload{p}))
}

// establish signs in and brings the tunnel up.
func (s *session) establish(ctx context.Context) error {
	if err := s.phase1(ctx); err != nil {
		return err
	}
	s.lastHeard = time.Now()
	if s.c.o.XAuth {
		if err := s.xauth(ctx); err != nil {
			if errors.Is(err, errTimeout) && s.c.aggressive() && s.c.rsaKey == nil {
				return fmt.Errorf("the server didn't ask for the sign-in: %w", err)
			}
			return err
		}
	}
	if err := s.modeConfig(ctx); err != nil {
		return err
	}
	return s.quick(ctx)
}

const dpdRetry = 4 * time.Second

// maintain keeps the session: it answers the server, renews the keys and notices a server that is gone. It returns errExpired when the whole
// session is due for renewal.
func (s *session) maintain(ctx context.Context) error {
	tick := time.NewTicker(s.c.tick())
	defer tick.Stop()
	keepalive := time.Now()
	var probed time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.t.failed:
			return s.t.err()
		case raw := <-s.in:
			if m, ok := s.receive(raw); ok {
				if err := s.dispatch(m, raw); err != nil {
					return err
				}
			}
		case now := <-tick.C:
			if now.Sub(keepalive) >= 20*time.Second {
				keepalive = now
				_ = s.t.natt.write([]byte{0xff})
			}
			if heard := s.t.heard(); heard.After(s.lastHeard) {
				s.lastHeard, s.dpdWaits = heard, 0
			}
			if s.dpd && now.Sub(s.lastHeard) >= s.c.o.DPDInterval && now.Sub(probed) >= min(dpdRetry, s.c.o.DPDInterval) {
				if s.dpdWaits >= 4 {
					return errDead
				}
				s.dpdWaits++
				s.dpdSeq++
				probed = now
				n := notification{protocol: protoISAKMP, kind: notifyDPD, spi: s.spi(), data: binary.BigEndian.AppendUint32(nil, s.dpdSeq)}
				if err := s.inform(payload{payloadNotify, n.encode()}); err != nil {
					return err
				}
			}
			s.retire(now)
			if now.After(s.rekeyAt) {
				return errExpired
			}
			if s.current == nil || now.After(s.current.rekeyAt) || s.current.exhausted() {
				if err := s.quick(ctx); err != nil {
					return fmt.Errorf("new keys: %w", err)
				}
			}
		}
	}
}

// retire ends the children another one replaced, and tells the server.
func (s *session) retire(now time.Time) {
	kept := s.children[:0:0]
	for _, c := range s.children {
		if c != s.current && (!c.retireAt.IsZero() && now.After(c.retireAt) || now.After(c.expires)) {
			_ = s.inform(payload{payloadDelete, encodeDelete(protoESP, binary.BigEndian.AppendUint32(nil, c.in.spi))})
			continue
		}
		kept = append(kept, c)
	}
	if len(kept) != len(s.children) {
		s.children = kept
		s.t.setChildren(kept, s.current)
	}
}

// close logs out: the server frees the address at once, not when it notices.
func (s *session) close() {
	if s.keyA == nil || s.t.natt == nil {
		return
	}
	for _, c := range s.children {
		_ = s.inform(payload{payloadDelete, encodeDelete(protoESP, binary.BigEndian.AppendUint32(nil, c.in.spi))})
	}
	_ = s.inform(payload{payloadDelete, encodeDelete(protoISAKMP, s.spi())})
}
