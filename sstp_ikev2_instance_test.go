//go:build with_sstp && with_ikev2

package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// selfSigned is a certificate and key for vpn.test and 127.0.0.1.
func selfSigned(t *testing.T) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.test"}, DNSNames: []string{"vpn.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// Against sing-box's own servers on the loopback: the right sign-in connects, and a wrong one ends in the words the app takes for a refused
// sign-in, for good (a second try with it could lock the account).
func TestSSTPAndIKEv2SignIn(t *testing.T) {
	cert, key := selfSigned(t)
	users := []any{map[string]any{"username": "ali", "password": "right"}}
	sstpPort, ikePort, nattPort := freePort(t), freePort(t), freePort(t)
	ctx, _ := newContext(config.DNS{})
	raw, _ := json.Marshal(map[string]any{"log": map[string]any{"disabled": true}, "endpoints": []any{
		map[string]any{"type": "sstp-server", "tag": "s", "listen": "127.0.0.1", "listen_port": sstpPort, "address": "10.9.0.1/24", "users": users,
			"tls": map[string]any{"enabled": true, "certificate": cert, "key": key}},
		map[string]any{"type": "ikev2-server", "tag": "i", "listen": "127.0.0.1", "listen_port": ikePort, "nat_traversal_port": nattPort, "address": "10.8.0.1/24", "users": users,
			"local_id": "vpn.test", "certificate": cert, "key": key},
	}})
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	server, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() }) // not a defer: the parallel subtests run after this function returns
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	clients := map[string]map[string]any{
		"sstp":  {"type": "sstp-client", "server": "127.0.0.1", "server_port": sstpPort, "tls": map[string]any{"enabled": true, "certificate": cert}},
		"ikev2": {"type": "ikev2-client", "server": "127.0.0.1", "server_port": ikePort, "nat_traversal_port": nattPort, "remote_id": "vpn.test", "certificate": cert},
	}
	for protocol, o := range clients {
		for password, want := range map[string]status.State{"right": status.StateConnected, "wrong": status.StateFailed} {
			t.Run(protocol+" "+password, func(t *testing.T) {
				t.Parallel()
				with := map[string]any{"username": "ali", "password": password}
				for k, v := range o {
					with[k] = v
				}
				b, _ := json.Marshal(with)
				e, err := New(config.Config{Tunnels: []config.Tunnel{{ID: "v", Name: "v", Protocol: protocol, Options: b}}, WorkDir: shortDir(t),
					Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}})
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				if err := e.Start(); err != nil {
					t.Fatal(err)
				}
				var st status.TunnelStatus
				for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
					if st = e.Status().Tunnels[0]; st.State == want {
						break
					}
				}
				if st.State != want {
					t.Fatalf("%+v, want %s", st, want)
				}
				if want == status.StateFailed {
					if !strings.HasPrefix(st.Error, refusedPrefix) {
						t.Errorf("error = %q", st.Error)
					}
					time.Sleep(3 * time.Second)
					if again := e.Status().Tunnels[0]; again.State != status.StateFailed {
						t.Errorf("it tried again by itself: %+v", again)
					}
				} else if st.Info == nil || len(st.Info.IPv4) == 0 {
					t.Errorf("info = %+v", st.Info)
				}
			})
		}
	}
}
