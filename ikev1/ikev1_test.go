package ikev1

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func init() {
	retransmits = []time.Duration{300 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("no %s in time", what)
}

func ready(t *testing.T, c *Client) Status {
	t.Helper()
	until(t, "tunnel", func() bool {
		if e := c.Status().Terminal; e != nil {
			t.Fatal(e)
		}
		return c.Status().Ready
	})
	return c.Status()
}

func ends(t *testing.T, c *Client, want string) {
	t.Helper()
	until(t, "end", func() bool { return c.Status().Terminal != nil })
	if got := c.Status().Terminal.Error(); !strings.Contains(got, want) {
		t.Errorf("error = %q, want %q", got, want)
	}
}

func ipv4(n int) []byte {
	p := make([]byte, 20+n)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], []byte{10, 7, 0, 2})
	copy(p[16:], []byte{192, 0, 2, 1})
	rand.Read(p[20:])
	return p
}

// echo sends packets of several sizes and waits for each to come back.
func echo(t *testing.T, c *Client, packets chan []byte) {
	t.Helper()
	for n := range 40 {
		p := ipv4(n * 31)
		if err := c.Write(p); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-packets:
			if !bytes.Equal(got[20:], p[20:]) || !bytes.Equal(got[16:20], p[12:16]) {
				t.Fatalf("packet %d came back different", n)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("packet %d did not come back", n)
		}
	}
}

func TestConnects(t *testing.T) {
	routes := []byte{10, 7, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0}
	for name, x := range map[string]struct {
		server *testServer
		change func(*Options)
		esp    string
	}{
		"main":            {&testServer{psk: "secret"}, nil, "aes256-sha256"},
		"main with XAUTH": {&testServer{psk: "secret", user: "ali", password: "right"}, nil, "aes256-sha256"},
		"aggressive":      {&testServer{psk: "secret", user: "ali", password: "right"}, func(o *Options) { o.Group = "staff" }, "aes256-sha256"},
		"pushed address":  {&testServer{psk: "secret", push: true}, nil, "aes256-sha256"},
		"draft of NAT-T":  {&testServer{psk: "secret", draft: true}, nil, "aes256-sha256"},
		"lost packets":    {&testServer{psk: "secret", dropFirst: true}, nil, "aes256-sha256"},
		"second group":    {&testServer{psk: "secret", group: 5}, func(o *Options) { o.Group = "staff" }, "aes256-sha256"},
		"GCM and PFS":     {&testServer{psk: "secret"}, func(o *Options) { o.ESPProposals = []string{"aes128gcm16-ecp256"} }, "aes128gcm16-ecp256"},
		"short SHA-1 key": {&testServer{psk: "secret"}, func(o *Options) { o.IKEProposals = []string{"aes256-sha1-modp1536"} }, "aes256-sha256"},
		"SHA-512, P-521": {&testServer{psk: "secret"}, func(o *Options) {
			o.IKEProposals, o.ESPProposals = []string{"aes192-sha512-ecp521"}, []string{"aes192-sha512"}
		}, "aes192-sha512"},
		"weak, when it may": {&testServer{psk: "secret"}, func(o *Options) {
			o.WeakCrypto, o.IKEProposals, o.ESPProposals = true, []string{"3des-md5-modp1024"}, []string{"3des-md5"}
		}, "3des-md5"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x.server.routes = routes
			s := startServer(t, x.server)
			c, packets := s.client(x.change)
			st := ready(t, c)
			if st.Config.Address != netip.MustParseAddr("10.7.0.2") || len(st.Config.DNS) != 1 || len(st.Config.Routes) != 1 || st.Config.Routes[0] != netip.MustParsePrefix("10.7.0.0/16") || len(st.Config.Domains) != 1 {
				t.Errorf("config = %+v", st.Config)
			}
			if st.Cipher != x.esp {
				t.Errorf("cipher = %q, want %q", st.Cipher, x.esp)
			}
			until(t, "keys on the server", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.quicks == 1 })
			echo(t, c, packets)
			c.Close()
			if x.server.dropFirst {
				return // a log out is said once
			}
			until(t, "log out", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.deletes >= 2 })
		})
	}
}

func TestRefusals(t *testing.T) {
	for name, x := range map[string]struct {
		server *testServer
		change func(*Options)
		want   string
	}{
		"wrong password":        {&testServer{psk: "k", user: "ali", password: "right"}, func(o *Options) { o.Password = "wrong" }, "authentication failed"},
		"wrong group key":       {&testServer{psk: "k"}, func(o *Options) { o.Group, o.PreSharedKey = "staff", "x" }, "pre-shared key is not the server's"},
		"wrong key, main":       {&testServer{psk: "k"}, func(o *Options) { o.PreSharedKey = "x" }, "the key is wrong"},
		"no NAT traversal":      {&testServer{psk: "k", noNATT: true}, nil, "NAT traversal"},
		"another name":          {&testServer{psk: "k"}, func(o *Options) { o.RemoteID = "other.test" }, `"vpn.test"`},
		"chooses what it wants": {&testServer{psk: "k", downgrade: true}, nil, "not offered"},
		"nothing in common":     {&testServer{psk: "k", group: 2}, nil, "none of the offered"},
		"nothing, aggressive":   {&testServer{psk: "k", group: 2}, func(o *Options) { o.Group = "staff" }, "none of the offered"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := startServer(t, x.server)
			c, _ := s.client(x.change)
			ends(t, c, x.want)
			s.mu.Lock()
			logins := s.logins
			s.mu.Unlock()
			time.Sleep(300 * time.Millisecond)
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.logins != logins || logins > 1 {
				t.Errorf("%d sign-ins: it tried again by itself", s.logins)
			}
		})
	}
}

func issue(t *testing.T, name string, ca *x509.Certificate, caKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true}
	if ca == nil {
		tpl.IsCA, tpl.KeyUsage, ca, caKey = true, x509.KeyUsageCertSign, tpl, k
	} else {
		tpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func TestCertificates(t *testing.T) {
	ca, caKey := issue(t, "ca", nil, nil)
	otherCA, _ := issue(t, "other", nil, nil)
	server, serverKey := issue(t, "vpn.test", ca, caKey)
	client, clientKey := issue(t, "ali", ca, caKey)
	der, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	for name, x := range map[string]struct {
		mode, authority, remote, want string
		user                          string
	}{
		"main":              {authority: certPEM(ca)},
		"aggressive":        {mode: "aggressive", authority: certPEM(ca)},
		"with XAUTH":        {authority: certPEM(ca), user: "ali"},
		"another authority": {authority: certPEM(otherCA), want: "not trusted"},
		"another name":      {authority: certPEM(ca), remote: "bank.test", want: "another name"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := startServer(t, &testServer{key: serverKey, cert: server, user: x.user, password: "p"})
			c, packets := s.client(func(o *Options) {
				o.ClientCertificate, o.ClientKey, o.Certificate = certPEM(client), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), x.authority
				o.Mode, o.RemoteID = x.mode, x.remote
			})
			if x.want != "" {
				ends(t, c, x.want)
				return
			}
			ready(t, c)
			until(t, "keys on the server", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.quicks == 1 })
			echo(t, c, packets)
		})
	}
}

func (s *testServer) only(t *testing.T) *testSession {
	t.Helper()
	for _, x := range s.sessions {
		return x
	}
	t.Fatal("no session")
	return nil
}

func TestRenewsItsKeys(t *testing.T) {
	s := startServer(t, &testServer{psk: "k"})
	c, packets := s.client(nil)
	ready(t, c)
	until(t, "keys on the server", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.quicks == 1 })
	echo(t, c, packets)
	// The server's side starts one.
	s.mu.Lock()
	s.only(t).startQuick()
	s.mu.Unlock()
	until(t, "new keys", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.quicks == 2 })
	time.Sleep(100 * time.Millisecond) // its last message is on its way
	echo(t, c, packets)
	// The server deletes the pair in use: the client makes another.
	s.mu.Lock()
	x := s.only(t)
	x.phase2(exchangeInfo, newMessageID(), []payload{{payloadDelete, encodeDelete(protoESP, binary.BigEndian.AppendUint32(nil, x.children[0].in.spi))}}, nil)
	s.mu.Unlock()
	until(t, "another pair", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.quicks == 3 })
	time.Sleep(100 * time.Millisecond)
	echo(t, c, packets)
	if !c.Status().Ready || s.logins != 1 {
		t.Errorf("status %+v after %d sign-ins", c.Status(), s.logins)
	}
}

// A server that drops an offer it doesn't take, instead of refusing it, still gets the group it wants: from the same address, before another.
func TestTriesTheNextGroupWhenIgnored(t *testing.T) {
	t.Parallel()
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dead.Close() })
	s := startServer(t, &testServer{psk: "k", group: 5, mute: true})
	c, packets := s.client(func(o *Options) {
		o.Mode = "aggressive"
		o.Lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")}, nil
		}
		dial := o.Dial
		o.Dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().String() == "192.0.2.1" {
				a = dead.LocalAddr().(*net.UDPAddr).AddrPort()
			}
			return dial(ctx, a)
		}
	})
	start := time.Now()
	ready(t, c)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("it took %v: the first group had all the retransmissions", d)
	}
	echo(t, c, packets)
}

// Silence is no refusal: the server may be off, so it is asked again, and every group gets its turn again.
func TestKeepsTryingWhenIgnored(t *testing.T) {
	t.Parallel()
	s := startServer(t, &testServer{psk: "k", group: 2, mute: true})
	c, _ := s.client(func(o *Options) { o.Mode = "aggressive" })
	until(t, "error", func() bool { return c.Status().LastError != nil })
	time.Sleep(2500 * time.Millisecond) // both groups
	if e := c.Status().Terminal; e != nil {
		t.Fatalf("it gave up: %v", e)
	}
	s.mu.Lock()
	s.group = 14
	s.mu.Unlock()
	ready(t, c)
}

func TestReconnects(t *testing.T) {
	s := startServer(t, &testServer{psk: "k", user: "ali", password: "p"})
	c, packets := s.client(func(o *Options) { o.DPDInterval = time.Second })
	ready(t, c)
	logins := func() int { s.mu.Lock(); defer s.mu.Unlock(); return s.logins }
	until(t, "probe", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.probes > 0 })
	c.UpdateNetwork()
	until(t, "second sign-in", func() bool {
		s.mu.Lock()
		q := s.quicks
		s.mu.Unlock()
		return q == 2 && logins() == 2 && c.Status().Ready
	})
	echo(t, c, packets)
	s.mu.Lock()
	s.deaf = true
	s.mu.Unlock()
	until(t, "notice that the server is gone", func() bool { return !c.Status().Ready })
	s.mu.Lock()
	s.deaf = false
	s.mu.Unlock()
	until(t, "third sign-in", func() bool { return logins() == 3 && c.Status().Ready })
	until(t, "keys on the server", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.quicks == 3 })
	echo(t, c, packets)
}

func TestReplay(t *testing.T) {
	p, _ := parseProposal("aes256-sha256", false, false)
	keys := bytes.Repeat([]byte{7}, espKeyBytes(p))
	c := &child{}
	c.in, _ = newDirection(p, 300, keys)
	c.out, _ = newDirection(p, 300, keys)
	var sent [][]byte
	for range 600 {
		b, err := c.seal(ipv4(10))
		if err != nil {
			t.Fatal(err)
		}
		sent = append(sent, b)
	}
	open := func(i int) error { _, err := c.open(bytes.Clone(sent[i])); return err }
	for _, x := range []struct {
		i  int
		ok bool
	}{{0, true}, {0, false}, {5, true}, {3, true}, {3, false}, {599, true}, {400, true}, {400, false}, {300, false}, {599, false}} {
		if err := open(x.i); (err == nil) != x.ok {
			t.Errorf("packet %d: %v", x.i, err)
		}
	}
	bad := bytes.Clone(sent[598])
	bad[30] ^= 1
	if _, err := c.open(bad); err == nil {
		t.Error("a changed packet opens")
	}
	if open(598) != nil {
		t.Error("a forged packet blocks the real one")
	}
}

func TestCheck(t *testing.T) {
	ok := Options{Server: "a", PreSharedKey: "k"}
	for name, x := range map[string]struct {
		change func(*Options)
		want   string
	}{
		"right":            {func(*Options) {}, ""},
		"no server":        {func(o *Options) { o.Server = "" }, "address is missing"},
		"no key":           {func(o *Options) { o.PreSharedKey = "" }, "needs a pre-shared key"},
		"mode":             {func(o *Options) { o.Mode = "fast" }, "main or aggressive"},
		"weak":             {func(o *Options) { o.IKEProposals = []string{"3des-sha1-modp1024"} }, "weak"},
		"weak allowed":     {func(o *Options) { o.IKEProposals, o.WeakCrypto = []string{"3des-sha1-modp1024"}, true }, ""},
		"unknown":          {func(o *Options) { o.IKEProposals = []string{"aes256-sha256-modp9"} }, "isn't supported"},
		"GCM in phase 1":   {func(o *Options) { o.IKEProposals = []string{"aes256gcm16-modp2048"} }, "only for ESP"},
		"two groups":       {func(o *Options) { o.ESPProposals = []string{"aes256-sha1-modp2048", "aes256-sha1"} }, "same group"},
		"certificate junk": {func(o *Options) { o.PreSharedKey, o.ClientCertificate = "", "x" }, "isn't PEM"},
	} {
		o := ok
		x.change(&o)
		err := Check(o)
		if (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}

func FuzzMessages(f *testing.F) {
	next, b := encodePayloads([]payload{{payloadSA, encodeSA(1, nil, []transform{testESPOffer})}, {payloadNotify, notification{kind: 14}.encode()}, {payloadDelete, encodeDelete(3, []byte{1, 2, 3, 4})}})
	f.Add(message{next: next, body: b, exchange: exchangeMain}.encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseMessage(b)
		if err != nil {
			return
		}
		p, err := parsePayloads(m.next, m.body)
		if err != nil {
			return
		}
		p.hashed()
		for _, x := range p.list {
			_, _ = parseSA(x.body)
			_, _ = parseNotification(x.body)
			_, _, _ = parseDelete(x.body)
			if a, err := parseAttributes(x.body); err == nil {
				_, _ = readConfig(a)
			}
		}
	})
}
