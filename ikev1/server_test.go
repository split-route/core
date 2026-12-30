package ikev1

import (
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// testServer is a small IKEv1 responder: enough of one to sign a client in, give it an address and echo its packets. It shares the codec and
// the ciphers with the client, but works out the hashes and the keys by itself, from the responder's side.
type testServer struct {
	t               *testing.T
	ike, natt       *net.UDPConn
	psk             string
	user, password  string // no user: no XAUTH
	key             *rsa.PrivateKey
	cert            *x509.Certificate
	noNATT          bool
	draft           bool
	mute            bool // say nothing when nothing offered will do
	downgrade       bool // choose something the client did not offer
	group           uint16
	life            uint32 // of an ESP association, told in a notification
	push            bool   // send the address unasked
	dropFirst       bool   // lose the first packet of each message, so everything is sent twice
	routes          []byte
	mu              sync.Mutex
	sessions        map[cookie]*testSession
	logins, quicks  int
	deletes, probes int
	seen            map[string]bool
	deaf            bool
}

type testSession struct {
	s          *testServer
	ci, cr     cookie
	h          algorithm
	p          proposal
	block      cipher.Block
	ivs        map[uint32][]byte
	last       []byte
	sa, idI    []byte
	ke, keI    []byte
	ni, nr     []byte
	secret     []byte
	d, a       []byte
	keyid      []byte
	aggressive bool
	conn       *net.UDPConn
	peer       *net.UDPAddr
	marker     bool
	children   []*child
	waiting    map[uint32]*child
	asked      uint32
	quickN     []byte
	sent       []byte
}

func startServer(t *testing.T, s *testServer) *testServer {
	t.Helper()
	s.t, s.sessions, s.seen = t, map[cookie]*testSession{}, map[string]bool{}
	for _, c := range []**net.UDPConn{&s.ike, &s.natt} {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		*c = u
		t.Cleanup(func() { u.Close() })
	}
	go s.read(s.ike, false)
	go s.read(s.natt, true)
	return s
}

func port(c *net.UDPConn) uint16 { return c.LocalAddr().(*net.UDPAddr).AddrPort().Port() }

func (s *testServer) read(c *net.UDPConn, natt bool) {
	b := make([]byte, 65535)
	for {
		n, peer, err := c.ReadFromUDP(b)
		if err != nil {
			return
		}
		s.mu.Lock()
		p := slices.Clone(b[:n])
		switch {
		case s.deaf:
		case natt && n < 4:
		case natt && binary.BigEndian.Uint32(p) != 0:
			s.esp(p)
		default:
			if natt {
				p = p[4:]
			}
			if s.dropFirst && !s.seen[string(p)] {
				s.seen[string(p)] = true
				break
			}
			s.message(p, c, peer, natt)
		}
		s.mu.Unlock()
	}
}

// esp opens a packet and sends it back with its addresses swapped, and a UDP packet's ports.
func (s *testServer) esp(b []byte) {
	for _, x := range s.sessions {
		for _, c := range x.children {
			if c.in.spi != binary.BigEndian.Uint32(b) {
				continue
			}
			p, err := c.open(b)
			if err != nil {
				s.t.Errorf("the server can't open an ESP packet: %v", err)
				return
			}
			p = slices.Clone(p)
			src := slices.Clone(p[12:16])
			copy(p[12:16], p[16:20])
			copy(p[16:20], src)
			if p[9] == 17 && len(p) >= 28 { // no checksum changes: they are sums
				p[20], p[21], p[22], p[23] = p[22], p[23], p[20], p[21]
			}
			out, _ := c.seal(p)
			_, _ = x.conn.WriteToUDP(out, x.peer)
			return
		}
	}
}

func (x *testSession) write(m message, list []payload, protect bool) {
	m.ci, m.cr = x.ci, x.cr
	m.next, m.body = encodePayloads(list)
	if protect {
		n := x.block.BlockSize()
		m.flags |= flagEncrypted
		for len(m.body)%n != 0 {
			m.body = append(m.body, 0)
		}
		cipher.NewCBCEncrypter(x.block, x.iv(m.id)).CryptBlocks(m.body, m.body)
		x.keep(m.id, m.body)
	}
	b := m.encode()
	if x.marker {
		b = append(make([]byte, 4), b...)
	}
	x.sent = b
	_, _ = x.conn.WriteToUDP(b, x.peer)
}

func (x *testSession) iv(id uint32) []byte {
	if id == 0 {
		return x.last
	}
	if iv, ok := x.ivs[id]; ok {
		return iv
	}
	return digest(x.h, x.last, binary.BigEndian.AppendUint32(nil, id))[:x.block.BlockSize()]
}

func (x *testSession) keep(id uint32, body []byte) {
	iv := slices.Clone(body[len(body)-x.block.BlockSize():])
	if id == 0 {
		x.last = iv
	} else {
		x.ivs[id] = iv
	}
}

func (x *testSession) phase2(exchange byte, id uint32, list []payload, before []byte) {
	_, rest := encodePayloads(list)
	h := prf(x.h, x.a, binary.BigEndian.AppendUint32(nil, id), before, rest)
	x.write(message{exchange: exchange, id: id}, append([]payload{{payloadHash, h}}, list...), true)
}

func (s *testServer) message(b []byte, conn *net.UDPConn, peer *net.UDPAddr, marker bool) {
	m, err := parseMessage(b)
	if err != nil {
		s.t.Errorf("the client sent a damaged message: %v", err)
		return
	}
	x := s.sessions[m.ci]
	if x == nil {
		if m.id != 0 || m.exchange != exchangeMain && m.exchange != exchangeAggressive {
			return
		}
		x = &testSession{s: s, ci: m.ci, ivs: map[uint32][]byte{}, waiting: map[uint32]*child{}, aggressive: m.exchange == exchangeAggressive}
		rand.Read(x.cr[:])
		s.sessions[m.ci] = x
	}
	if s.seen["done"+string(b)] { // sent again: this server answers it only once
		return
	}
	s.seen["done"+string(b)] = true
	x.conn, x.peer, x.marker = conn, peer, marker
	body := m.body
	if m.flags&flagEncrypted != 0 {
		if x.block == nil || len(body)%x.block.BlockSize() != 0 || len(body) == 0 {
			return
		}
		plain := make([]byte, len(body))
		cipher.NewCBCDecrypter(x.block, x.iv(m.id)).CryptBlocks(plain, body)
		x.keep(m.id, body)
		body = plain
	}
	p, err := parsePayloads(m.next, body)
	if err != nil {
		return // a wrong key: a real server is silent too
	}
	if m.id != 0 {
		_, rest, ok := p.hashed()
		if m.exchange == exchangeInfo || m.exchange == exchangeTransaction {
			if got, _ := p.get(payloadHash); !ok || !hmac.Equal(got, prf(x.h, x.a, binary.BigEndian.AppendUint32(nil, m.id), rest)) {
				s.t.Errorf("a message of exchange %d has a wrong hash", m.exchange)
				return
			}
		}
	}
	switch m.exchange {
	case exchangeMain, exchangeAggressive:
		x.phase1(p)
	case exchangeTransaction:
		x.transaction(m, p)
	case exchangeQuick:
		x.quick(m, p)
	case exchangeInfo:
		for _, n := range p.all(payloadNotify) {
			if n, _ := parseNotification(n); n.kind == notifyDPD {
				s.probes++
				x.phase2(exchangeInfo, newMessageID(), []payload{{payloadNotify, notification{protocol: 1, kind: notifyDPDAck, spi: n.spi, data: n.data}.encode()}}, nil)
			}
		}
		s.deletes += len(p.all(payloadDelete))
	}
}

func (x *testSession) choose(sa []byte) (transform, bool) {
	offers, err := parseSA(sa)
	if err != nil {
		x.s.t.Errorf("the client's SA: %v", err)
		return transform{}, false
	}
	for _, t := range offers[0].transforms {
		if x.s.group != 0 && attr(t.attrs, attrGroup) != uint32(x.s.group) {
			continue
		}
		for _, c := range ciphers {
			if !c.aead && uint32(c.id) == attr(t.attrs, attrCipher) && uint32(c.bits) == attr(t.attrs, attrKeyLength) {
				x.p.cipher = c
			}
		}
		for _, h := range hashes {
			if uint32(h.id) == attr(t.attrs, attrHash) {
				x.p.hash, x.h = h, h
			}
		}
		for _, g := range groups {
			if uint32(g.id) == attr(t.attrs, attrGroup) {
				x.p.group = g
			}
		}
		return t, true
	}
	return transform{}, false
}

func (x *testSession) vendors() []payload {
	if x.s.noNATT {
		return []payload{{payloadVendor, vendorDPD}}
	}
	if x.s.draft {
		return []payload{{payloadVendor, vendorNATT02}, {payloadVendor, vendorDPD}}
	}
	return []payload{{payloadVendor, vendorNATT}, {payloadVendor, vendorNATT02}, {payloadVendor, vendorDPD}}
}

func (x *testSession) derive(p payloads) []byte {
	x.keI, _ = p.get(payloadKE)
	x.ni, _ = p.get(payloadNonce)
	k, _ := newKeyPair(x.p.group.id)
	x.ke = k.public
	x.nr = make([]byte, 20)
	rand.Read(x.nr)
	x.secret, _ = k.shared(x.keI)
	h := x.h
	if x.s.key != nil {
		x.keyid = prf(h, append(slices.Clone(x.ni), x.nr...), x.secret)
	} else {
		x.keyid = prf(h, []byte(x.s.psk), x.ni, x.nr)
	}
	x.d = prf(h, x.keyid, x.secret, x.ci[:], x.cr[:], []byte{0})
	x.a = prf(h, x.keyid, x.d, x.secret, x.ci[:], x.cr[:], []byte{1})
	e := prf(h, x.keyid, x.a, x.secret, x.ci[:], x.cr[:], []byte{2})
	if len(e) < x.p.cipher.keyBytes {
		k1 := prf(h, e, []byte{0})
		k2 := prf(h, e, k1)
		e = append(k1, k2...)
	}
	x.block, _ = newBlock(x.p.cipher, e[:x.p.cipher.keyBytes])
	x.last = digest(h, x.keI, x.ke)[:x.block.BlockSize()]
	return x.ke
}

func (x *testSession) proof() (id []byte, out []payload) {
	id = []byte{2, 0, 0, 0, 'v', 'p', 'n', '.', 't', 'e', 's', 't'}
	h := prf(x.h, x.keyid, x.ke, x.keI, x.cr[:], x.ci[:], x.sa, id)
	if x.s.key == nil {
		return id, []payload{{payloadHash, h}}
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, x.s.key, crypto.Hash(0), h)
	if err != nil {
		x.s.t.Error(err)
	}
	return id, []payload{{payloadCert, append([]byte{4}, x.s.cert.Raw...)}, {payloadSig, sig}}
}

// signedIn checks the client's own proof.
func (x *testSession) signedIn(p payloads) bool {
	want := prf(x.h, x.keyid, x.keI, x.ke, x.ci[:], x.cr[:], x.sa, x.idI)
	if x.s.key == nil {
		got, _ := p.get(payloadHash)
		return hmac.Equal(got, want)
	}
	cert, _ := p.get(payloadCert)
	sig, _ := p.get(payloadSig)
	c, err := x509.ParseCertificate(cert[1:])
	return err == nil && rsa.VerifyPKCS1v15(c.PublicKey.(*rsa.PublicKey), 0, want, sig) == nil
}

func (x *testSession) phase1(p payloads) {
	kind := byte(exchangeMain)
	if x.aggressive {
		kind = exchangeAggressive
	}
	if x.sa == nil {
		x.sa, _ = p.get(payloadSA)
		x.sa = slices.Clone(x.sa)
		t, ok := x.choose(x.sa)
		if !ok {
			delete(x.s.sessions, x.ci)
			if x.s.mute {
				return
			}
			x.write(message{exchange: exchangeInfo}, []payload{{payloadNotify, notification{protocol: 1, kind: notifyNoProposal}.encode()}}, false)
			return
		}
		if x.s.downgrade {
			t.attrs = slices.Clone(t.attrs)
			t.attrs[0] = basic(attrCipher, 1) // DES
		}
		first := append([]payload{{payloadSA, encodeSA(1, nil, []transform{t})}}, x.vendors()...)
		if !x.aggressive {
			x.write(message{exchange: kind}, first, false)
			return
		}
		x.idI, _ = p.get(payloadID)
		x.idI = slices.Clone(x.idI)
		x.derive(p)
		id, proof := x.proof()
		x.write(message{exchange: kind}, append(append(first, payload{payloadKE, x.ke}, payload{payloadNonce, x.nr}, payload{payloadID, id}), proof...), false)
		return
	}
	if x.block == nil {
		x.derive(p)
		x.write(message{exchange: kind}, []payload{{payloadKE, x.ke}, {payloadNonce, x.nr}}, false)
		return
	}
	if !x.marker {
		x.s.t.Error("the client signs in on port 500")
	}
	if !x.aggressive {
		x.idI, _ = p.get(payloadID)
	}
	if !x.signedIn(p) {
		return
	}
	if !x.aggressive {
		id, proof := x.proof()
		x.write(message{exchange: kind}, append([]payload{{payloadID, id}}, proof...), true)
	}
	x.s.logins++
	switch {
	case x.s.user != "":
		x.asked = newMessageID()
		x.phase2(exchangeTransaction, x.asked, []payload{{payloadAttr, encodeAttributes([]byte{cfgRequest, 0, 0, 7}, []attribute{basic(xauthType, 0), {kind: xauthUser}, {kind: xauthPassword}})}}, nil)
	case x.s.push:
		x.phase2(exchangeTransaction, newMessageID(), []payload{{payloadAttr, x.config(cfgSet, 9)}}, nil)
	}
}

func (x *testSession) config(kind byte, id uint16) []byte {
	return encodeAttributes([]byte{kind, 0, byte(id >> 8), byte(id)}, []attribute{
		{kind: cfgAddress, value: []byte{10, 7, 0, 2}}, {kind: cfgNetmask, value: []byte{255, 255, 255, 255}}, {kind: cfgDNS, value: []byte{10, 7, 0, 1}},
		{kind: cfgSplitInclude, value: x.s.routes}, {kind: cfgSplitDNS, value: []byte("corp.test")},
	})
}

func (x *testSession) transaction(m message, p payloads) {
	b, _ := p.get(payloadAttr)
	attrs, _ := parseAttributes(b[4:])
	switch {
	case b[0] == cfgReply && m.id == x.asked:
		u, _ := has(attrs, xauthUser)
		w, _ := has(attrs, xauthPassword)
		ok := uint16(0)
		if string(u.value) == x.s.user && string(w.value) == x.s.password {
			ok = 1
		}
		x.phase2(exchangeTransaction, newMessageID(), []payload{{payloadAttr, encodeAttributes([]byte{cfgSet, 0, 0, 8}, []attribute{basic(xauthStatus, ok)})}}, nil)
	case b[0] == cfgRequest && !x.s.push:
		x.phase2(exchangeTransaction, m.id, []payload{{payloadAttr, x.config(cfgReply, binary.BigEndian.Uint16(b[2:]))}}, nil)
	}
}

// newTestChild derives the keys as RFC 2409, 5.5 has them.
func (x *testSession) newTestChild(p proposal, spiIn, spiOut, secret, nonces []byte) *child {
	material := func(spi []byte) []byte {
		seed := slices.Concat(secret, []byte{protoESP}, spi, nonces)
		k1 := prf(x.h, x.d, seed)
		k2 := prf(x.h, x.d, k1, seed)
		k3 := prf(x.h, x.d, k2, seed)
		k4 := prf(x.h, x.d, k3, seed)
		return slices.Concat(k1, k2, k3, k4, prf(x.h, x.d, k4, seed))[:espKeyBytes(p)]
	}
	c := &child{}
	c.in, _ = newDirection(p, binary.BigEndian.Uint32(spiIn), material(spiIn))
	c.out, _ = newDirection(p, binary.BigEndian.Uint32(spiOut), material(spiOut))
	return c
}

func (x *testSession) quick(m message, p payloads) {
	id := binary.BigEndian.AppendUint32(nil, m.id)
	h, rest, _ := p.hashed()
	if x.quickN != nil && m.id == x.asked { // the answer to one we started
		x.finishQuick(m, p)
		return
	}
	if c, ok := x.waiting[m.id]; ok {
		delete(x.waiting, m.id)
		x.children = append(x.children, c)
		x.s.quicks++
		return
	}
	if !hmac.Equal(h, prf(x.h, x.a, id, rest)) {
		x.s.t.Error("Quick Mode has a wrong hash")
		return
	}
	sa, _ := p.get(payloadSA)
	nonce, _ := p.get(payloadNonce)
	offers, _ := parseSA(sa)
	t := offers[0].transforms[0]
	mode := uint32(modeUDPTunnel)
	if x.s.draft {
		mode = modeUDPTunnelDraft
	}
	if attr(t.attrs, espMode) != mode {
		x.s.t.Errorf("encapsulation mode %d", attr(t.attrs, espMode))
	}
	esp := testESP(t)
	spi, nr := binary.BigEndian.AppendUint32(nil, newSPI()), make([]byte, 16)
	rand.Read(nr)
	out := []payload{{payloadSA, encodeSA(protoESP, spi, []transform{t})}, {payloadNonce, nr}}
	var secret []byte
	if ke, ok := p.get(payloadKE); ok {
		k, _ := newKeyPair(uint16(attr(t.attrs, espGroup)))
		secret, _ = k.shared(ke)
		out = append(out, payload{payloadKE, k.public})
	}
	for _, i := range p.all(payloadID) {
		out = append(out, payload{payloadID, i})
	}
	if x.s.life != 0 {
		data := encodeAttributes(nil, []attribute{basic(espLifeType, 1), {kind: espLife, value: binary.BigEndian.AppendUint32(nil, x.s.life)}})
		out = append(out, payload{payloadNotify, notification{protocol: protoESP, kind: notifyLifetime, spi: spi, data: data}.encode()})
	}
	x.waiting[m.id] = x.newTestChild(esp, spi, offers[0].spi, secret, slices.Concat(nonce, nr))
	x.phase2(exchangeQuick, m.id, out, nonce)
	x.repeat(m.id, x.sent)
}

// repeat sends the second message of a Quick Mode again until the third is here, as real servers do.
func (x *testSession) repeat(id uint32, b []byte) {
	time.AfterFunc(200*time.Millisecond, func() {
		x.s.mu.Lock()
		defer x.s.mu.Unlock()
		if _, ok := x.waiting[id]; ok {
			_, _ = x.conn.WriteToUDP(b, x.peer)
			x.repeat(id, b)
		}
	})
}

func testESP(t transform) (p proposal) {
	for _, c := range ciphers {
		if c.esp == uint16(t.id) && uint32(c.bits) == attr(t.attrs, espKeyLength) {
			p.cipher = c
		}
	}
	for _, h := range hashes {
		if uint32(h.esp) == attr(t.attrs, espAuth) {
			p.hash = h
		}
	}
	return p
}

var testESPOffer = transform{12, []attribute{basic(espLifeType, 1), basic(espLife, 3600), basic(espMode, modeUDPTunnel), basic(espAuth, 5), basic(espKeyLength, 256)}}

// startQuick renews the keys from the server's side.
func (x *testSession) startQuick() {
	x.quickN = make([]byte, 16)
	rand.Read(x.quickN)
	x.asked = newMessageID()
	x.phase2(exchangeQuick, x.asked, []payload{{payloadSA, encodeSA(protoESP, []byte{0, 1, 2, 3}, []transform{testESPOffer})}, {payloadNonce, x.quickN},
		{payloadID, []byte{4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}, {payloadID, []byte{1, 0, 0, 0, 10, 7, 0, 2}}}, nil)
}

func (x *testSession) finishQuick(m message, p payloads) {
	id := binary.BigEndian.AppendUint32(nil, m.id)
	h, rest, _ := p.hashed()
	if !hmac.Equal(h, prf(x.h, x.a, id, x.quickN, rest)) {
		x.s.t.Error("the client's answer to Quick Mode has a wrong hash")
	}
	sa, _ := p.get(payloadSA)
	nr, _ := p.get(payloadNonce)
	offers, _ := parseSA(sa)
	nonces := slices.Concat(x.quickN, nr)
	x.children = []*child{x.newTestChild(testESP(testESPOffer), []byte{0, 1, 2, 3}, offers[0].spi, nil, nonces)}
	x.write(message{exchange: exchangeQuick, id: m.id}, []payload{{payloadHash, prf(x.h, x.a, []byte{0}, id, nonces)}}, true)
	x.quickN = nil
	x.s.quicks++
}

// client is a client of s, and the packets that come out of its tunnel.
func (s *testServer) client(change func(*Options)) (*Client, chan []byte) {
	s.t.Helper()
	packets := make(chan []byte, 64)
	o := Options{
		Server: "vpn.test", Port: port(s.ike), NATPort: port(s.natt), PreSharedKey: s.psk, XAuth: s.user != "", Username: s.user, Password: s.password,
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Dial: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "udp", a.String())
		},
		Deliver: func(p []byte) { packets <- slices.Clone(p) },
	}
	if change != nil {
		change(&o)
	}
	c, err := New(o)
	if err != nil {
		s.t.Fatal(err)
	}
	c.every = 20 * time.Millisecond
	if err := c.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { c.Close() })
	return c, packets
}

// StartEchoServer runs a testServer for a test outside this package, and returns its two ports.
func StartEchoServer(t *testing.T, key, user, password string) (ike, natt uint16) {
	s := startServer(t, &testServer{psk: key, user: user, password: password})
	return port(s.ike), port(s.natt)
}
