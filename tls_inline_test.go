//go:build with_openvpn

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
	"strings"
	"testing"
	"time"

	"github.com/split-route/core/config"
)

// testPEM makes a self-signed certificate and its key, as the lines sing-box takes inline.
func testPEM(t *testing.T) (cert, key []string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	lines := func(typ string, b []byte) []string {
		return strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}))), "\n")
	}
	return lines("CERTIFICATE", der), lines("PRIVATE KEY", kb)
}

// A custom CA and a client certificate are inline PEM lines (their *_path forms are refused): the engine must accept that shape,
// and a WireGuard server with several peers and `reserved` must start.
func TestInlineTLSMaterialAndWireGuardPeersStart(t *testing.T) {
	cert, key := testPEM(t)
	tls := map[string]any{"enabled": true, "server_name": "s.example.com", "certificate": cert, "client_certificate": cert, "client_key": key}
	trojan, _ := json.Marshal(map[string]any{"type": "trojan", "server": "a.example.com", "server_port": 443, "password": "p", "tls": tls})
	const wgKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	const wgPub = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	wg, _ := json.Marshal(map[string]any{"type": "wireguard", "address": []string{"10.0.0.2/32"}, "private_key": wgKey, "peers": []map[string]any{
		{"address": "a.example.com", "port": 51820, "public_key": wgPub, "allowed_ips": []string{"10.0.0.0/24"}, "reserved": []int{1, 2, 3}},
		{"address": "b.example.com", "port": 51821, "public_key": wgPub, "allowed_ips": []string{"10.1.0.0/24"}, "persistent_keepalive_interval": 25},
	}})
	for name, c := range map[string]struct{ protocol, opts string }{"trojan": {"trojan", string(trojan)}, "wireguard": {"wireguard", string(wg)}} {
		t.Run(name, func(t *testing.T) {
			if err := config.CheckTunnel(c.protocol, []byte(c.opts)); err != nil {
				t.Fatalf("check: %v", err)
			}
			e, err := New(config.Config{Tunnels: []config.Tunnel{{ID: "n1", Name: "n", Protocol: c.protocol, Options: []byte(c.opts)}}, WorkDir: shortDir(t),
				Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Start(); err != nil {
				t.Fatalf("the engine refused the options: %v", err)
			}
			e.Stop()
		})
	}
	// The path forms stay refused: inline only.
	for name, opts := range map[string]string{
		"client key path":  `{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"client_key_path":"/etc/key"}}`,
		"client cert path": `{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"Client_Certificate_Path":"/etc/cert"}}`,
	} {
		if config.CheckTunnel("trojan", []byte(opts)) == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
