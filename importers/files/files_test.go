package files

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/links"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parsed(t *testing.T, data []byte, password string) Result {
	t.Helper()
	r, err := Parse(data, password)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func node(t *testing.T, r Result, name string) links.Node {
	t.Helper()
	for _, n := range r.Nodes {
		if n.Name == name {
			return n
		}
	}
	t.Fatalf("no server %q in %+v, skipped %+v", name, r.Nodes, r.Skipped)
	return links.Node{}
}

func skipped(r Result, name string) string {
	for _, s := range r.Skipped {
		if s.Label == name {
			return s.Reason
		}
	}
	return ""
}

// want checks options: a value is compared as text, "*" is anything, and "" is absent.
func want(t *testing.T, n links.Node, options map[string]string) {
	t.Helper()
	for k, w := range options {
		v, ok := n.Options[k]
		b, _ := json.Marshal(v)
		got := strings.Trim(string(b), `"`)
		if ok != (w != "") || w != "" && w != "*" && got != w {
			t.Errorf("%s: %s = %s, want %q", n.Name, k, got, w)
		}
	}
}

// One profile in each form Apple's tools and administrators hand out: XML, binary, and signed in DER and BER.
func TestMobileConfig(t *testing.T) {
	for file, signed := range map[string]bool{"office.mobileconfig": false, "binary.mobileconfig": false, "signed.mobileconfig": true, "signed-ber.mobileconfig": true} {
		t.Run(file, func(t *testing.T) {
			r := parsed(t, read(t, file), "")
			if r.Signed != signed || r.NeedsPassword {
				t.Errorf("signed %v, needs password %v", r.Signed, r.NeedsPassword)
			}
			n := node(t, r, "EAP")
			want(t, n, map[string]string{"type": "ikev2-client", "server": "vpn.example.com", "remote_id": "", "local_id": "ali", "certificate": "*", "ike_proposals": "", "esp_proposals": `["aes256-sha1-modp2048-none"]`, "username": "", "password": ""})
			if n.Username != "ali" || n.Password != "pw" || n.Server != "vpn.example.com:500" {
				t.Errorf("%+v", n)
			}
			want(t, node(t, r, "Certificate"), map[string]string{"server": "192.0.2.1", "remote_id": "vpn.example.com", "client_certificate": "*", "client_key": "*", "certificate": "*"})
			want(t, node(t, r, "EAP-TLS"), map[string]string{"eap_tls": "*", "client_certificate": ""})
			want(t, node(t, r, "Key"), map[string]string{"pre_shared_key": "s3cret", "remote_id": "srv", "certificate": ""})
			n = node(t, r, "Cisco")
			want(t, n, map[string]string{"type": "ikev1-client", "group": "staff", "pre_shared_key": "s3cret", "xauth": "", "weak_crypto": ""})
			if n.Protocol != "ikev1" || n.Username != "ali" {
				t.Errorf("%+v", n)
			}
			if n := node(t, r, "WG"); n.Protocol != "wireguard" {
				t.Errorf("%+v", n)
			}
			n = node(t, r, "OVPN")
			if n.Protocol != "openvpn" || n.Server != "o.example.com:1194" || n.Username != "ali" || !strings.Contains(n.Profile, "<ca>\n-----BEGIN") || strings.Contains(n.Profile, "on-demand") {
				t.Errorf("%+v", n)
			}
			want(t, node(t, r, "AC"), map[string]string{"server": "ac.example.com", "auth_group": "staff"})
			for name, reason := range map[string]string{"L2": "L2TP", "Enrolled": "isn't in the file", "Triple": "3DES", "Other": "com.example.vpn"} {
				if got := skipped(r, name); !strings.Contains(got, reason) {
					t.Errorf("%s: skipped with %q, want %q", name, got, reason)
				}
			}
		})
	}
}

func TestCertificatePassword(t *testing.T) {
	b := read(t, "password.mobileconfig")
	if r := parsed(t, b, ""); !r.NeedsPassword || len(r.Nodes)+len(r.Skipped) != 0 {
		t.Errorf("%+v", r)
	}
	if _, err := Parse(b, "wrong"); err == nil || !strings.Contains(err.Error(), "password is wrong") {
		t.Errorf("wrong password: %v", err)
	}
	want(t, node(t, parsed(t, b, "pässword"), "Asks"), map[string]string{"client_certificate": "*", "client_key": "*"})
}

func TestReadIdentity(t *testing.T) {
	for file, password := range map[string]string{"modern.p12": "pässword", "old.p12": "old", "nopassword.p12": ""} {
		id, err := readIdentity(read(t, file), password)
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		// The key's own certificate comes first.
		if _, c := certificatePEM([]byte(id.cert)); c == nil || c.Subject.CommonName != "ali" || !strings.Contains(id.key, "PRIVATE KEY") {
			t.Errorf("%s: %+v", file, c)
		}
		if password == "" {
			continue
		}
		if _, err := readIdentity(read(t, file), ""); !errors.Is(err, errPasswordNeeded) {
			t.Errorf("%s without a password: %v", file, err)
		}
		if _, err := readIdentity(read(t, file), "x"); !errors.Is(err, errPasswordWrong) {
			t.Errorf("%s with a wrong password: %v", file, err)
		}
	}
}

// A file can't keep the service busy: the work it asks for is bounded, in the old ciphers too.
func TestIterationsAreBounded(t *testing.T) {
	for _, file := range []string{"old.p12", "modern.p12"} {
		b := read(t, file)
		i := bytes.LastIndex(b, []byte{2, 2, 8, 0}) // the MAC's count, 2048, ends the file
		if i != len(b)-4 {
			t.Fatalf("%s: no iteration count at the end", file)
		}
		var p pfx
		if _, err := asn1.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		p.Mac.Iterations = maxKDFIterations + 1
		big, err := asn1.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readIdentity(big, "x"); !errors.Is(err, errPKCS12) {
			t.Errorf("%s: %v", file, err)
		}
	}
}

// Lengths left open, one inside the other, must not cost more than the file's size: this runs in the service.
func TestDamagedSignedFileEndsQuickly(t *testing.T) {
	b := append([]byte{0x30, 0x80, 6, 9}, oidSignedDER...)
	b = append(append(b, 0xa0, 0x80), bytes.Repeat([]byte{0x30, 0x80}, 1<<20)...)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, ok := unwrapSigned(b); ok {
			t.Error("a damaged file is read")
		}
		whole := read(t, "signed-ber.mobileconfig")
		for i := range whole {
			_, _ = unwrapSigned(whole[:i])
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("still reading")
	}
}

func TestSSwan(t *testing.T) {
	p12 := base64.StdEncoding.EncodeToString(read(t, "old.p12"))
	r := parsed(t, []byte(`{"uuid":"u","name":"EAP","type":"ikev2-eap","remote":{"addr":"vpn.example.com","port":4501,"id":"srv"},"local":{"eap_id":"ali"},"ike-proposal":"aes256-sha256-modp2048,aes256gcm16-ecp384","mtu":1300}`), "")
	n := node(t, r, "EAP")
	want(t, n, map[string]string{"server": "vpn.example.com", "server_port": "4501", "transport": "udp_encapsulation", "remote_id": "srv", "ike_proposals": `["aes256-sha256-modp2048"]`, "mtu": "1300"})
	if n.Username != "ali" {
		t.Errorf("%+v", n)
	}
	cert := []byte(`{"name":"C","type":"ikev2-cert","remote":{"addr":"a.b"},"local":{"p12":"` + p12 + `"}}`)
	if r := parsed(t, cert, ""); !r.NeedsPassword {
		t.Errorf("%+v", r)
	}
	want(t, node(t, parsed(t, cert, "old"), "C"), map[string]string{"client_certificate": "*", "client_key": "*"})
	want(t, node(t, parsed(t, bytes.Replace(cert, []byte("ikev2-cert"), []byte("ikev2-eap-tls"), 1), "old"), "C"), map[string]string{"eap_tls": "*", "client_key": ""})
	for text, reason := range map[string]string{
		`{"name":"x","type":"ikev2-byod-eap","remote":{"addr":"a.b"}}`:                              "isn't supported",
		`{"name":"x","type":"ikev2-cert","remote":{"addr":"a.b"}}`:                                  "isn't in the file",
		`{"name":"x","type":"ikev2-eap","remote":{"addr":"a.b"},"ike-proposal":"aes256ccm16-x448"}`: "encryption",
		`{"name":"x","type":"ikev2-eap","remote":{}}`:                                               "address is missing",
	} {
		if got := skipped(parsed(t, []byte(text), ""), "x"); !strings.Contains(got, reason) {
			t.Errorf("%s: skipped with %q", text, got)
		}
	}
}

func utf16le(s string) []byte {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func TestOthers(t *testing.T) {
	pcf := "[main]\r\nDescription=Head office\r\nHost=old.example.com\r\nAuthType=1\r\nGroupName=staff\r\n!GroupPwd=\r\nenc_GroupPwd=" + hideCisco("s3cret") + "\r\nUsername=ali\r\nDHGroup=2\r\nTunnelingMode=0\r\n"
	n := node(t, parsed(t, []byte(pcf), ""), "Head office")
	want(t, n, map[string]string{"server": "old.example.com", "group": "staff", "pre_shared_key": "s3cret", "weak_crypto": ""})
	if n.Username != "ali" || n.Warning == "" {
		t.Errorf("%+v", n)
	}
	if got := skipped(parsed(t, []byte(strings.Replace(pcf, "AuthType=1", "AuthType=5", 1)), ""), "Head office"); !strings.Contains(got, "group password") {
		t.Errorf("mutual group: %q", got)
	}
	if got := skipped(parsed(t, []byte(strings.Replace(pcf, "TunnelingMode=0", "TunnelingMode=1", 1)), ""), "Head office"); !strings.Contains(got, "TCP") {
		t.Errorf("over TCP: %q", got)
	}
	pbk := "[Work]\r\nEncoding=1\r\nVpnStrategy=7\r\nDEVICE=vpn\r\nPhoneNumber=vpn.example.com\r\n[Web]\r\nVpnStrategy=5\r\nPhoneNumber=sstp.example.com\r\n[Old]\r\nVpnStrategy=3\r\nPhoneNumber=l2tp.example.com\r\n[Card]\r\nVpnStrategy=7\r\nCustomAuthKey=13\r\nPhoneNumber=c.example.com\r\n"
	for _, b := range [][]byte{[]byte(pbk), utf16le(pbk)} {
		r := parsed(t, b, "")
		if n := node(t, r, "Work"); n.Protocol != "ikev2" || n.Options["server"] != "vpn.example.com" {
			t.Errorf("%+v", n)
		}
		if n := node(t, r, "Web"); n.Protocol != "sstp" {
			t.Errorf("%+v", n)
		}
		if !strings.Contains(skipped(r, "Old"), "L2TP") || !strings.Contains(skipped(r, "Card"), "in Windows") {
			t.Errorf("skipped %+v", r.Skipped)
		}
	}
	r := parsed(t, []byte(`<?xml version="1.0" encoding="UTF-8"?><AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/"><ServerList>
		<HostEntry><HostName>Main</HostName><HostAddress>ac.example.com</HostAddress><UserGroup>staff</UserGroup></HostEntry>
		<HostEntry><HostName>bare.example.com</HostName></HostEntry>
		<HostEntry><HostName>Ike</HostName><HostAddress>i.example.com</HostAddress><PrimaryProtocol>IPsec<StandardAuthenticationOnly>true</StandardAuthenticationOnly></PrimaryProtocol></HostEntry></ServerList></AnyConnectProfile>`), "")
	want(t, node(t, r, "Main"), map[string]string{"server": "ac.example.com/staff"})
	want(t, node(t, r, "bare.example.com"), map[string]string{"server": "bare.example.com"})
	if !strings.Contains(skipped(r, "Ike"), "IPsec") {
		t.Errorf("skipped %+v", r.Skipped)
	}
	// Everything else still goes to the share links' importer.
	if r := parsed(t, []byte("trojan://p@a.example.com:443#T"), ""); len(r.Nodes) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestRefusesFiles(t *testing.T) {
	for name, x := range map[string]struct {
		data []byte
		want string
	}{
		"a certificate alone": {read(t, "old.p12"), "not a server's configuration"},
		"no VPN":              {[]byte(`<plist version="1.0"><dict><key>PayloadContent</key><array/></dict></plist>`), "no VPN"},
		"encrypted":           {[]byte(`<plist version="1.0"><dict><key>EncryptedPayloadContent</key><data>AAAA</data></dict></plist>`), "encrypted"},
		"cut short":           {read(t, "office.mobileconfig")[:3000], "damaged"},
		"binary, cut short":   {read(t, "binary.mobileconfig")[:900], "damaged"},
		"empty":               {nil, "nothing to import"},
	} {
		if _, err := Parse(x.data, ""); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}

// What the importer lets through, the engine takes: a server it can't start would stop every other one.
func FuzzParse(f *testing.F) {
	for _, name := range []string{"binary.mobileconfig", "password.mobileconfig", "signed.mobileconfig", "signed-ber.mobileconfig", "old.p12"} {
		f.Add(read(f, name))
	}
	f.Add([]byte("[main]\nHost=a\nGroupPwd=b"))
	f.Add([]byte("[x]\nVpnStrategy=7\nPhoneNumber=a"))
	f.Add([]byte(`{"type":"ikev2-eap","remote":{"addr":"a"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data, "")
		if err != nil {
			return
		}
		for _, n := range r.Nodes {
			if n.Protocol != "ikev1" && n.Protocol != "ikev2" && n.Protocol != "sstp" {
				continue
			}
			b, err := json.Marshal(n.Options)
			if err == nil {
				err = config.CheckTunnel(n.Protocol, b)
			}
			if err != nil {
				t.Errorf("%+v: %v", n, err)
			}
		}
	})
}
