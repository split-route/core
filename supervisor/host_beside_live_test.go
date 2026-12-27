//go:build with_openvpn && with_gvisor

package supervisor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// openVPNServer runs sing-box's own OpenVPN server for one user, and returns a profile for it. 203.0.113.1 behind it is webPort here.
func openVPNServer(t *testing.T, webPort int) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	cert, keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	port := freePort(t)
	text, _ := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"endpoints": []any{map[string]any{"type": "openvpn-server", "tag": "s", "mode": "tls", "network": "tcp", "listen": "127.0.0.1", "listen_port": port, "address": []string{"10.77.0.1/24"},
			"topology": "subnet", "users": []any{map[string]any{"username": "u", "password": "right"}},
			"tls": map[string]any{"certificate": []string{cert}, "key": []string{keyPEM}, "verify_client_certificate": "none"}}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct", "rules": []any{map[string]any{"ip_cidr": "203.0.113.1/32", "outbound": "direct", "override_address": "127.0.0.1", "override_port": webPort}}},
	})
	ctx := include.Context(context.Background())
	var o option.Options
	if err := json.UnmarshalContext(ctx, text, &o); err != nil {
		t.Fatal(err)
	}
	srv, err := box.New(box.Options{Context: ctx, Options: o})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return fmt.Sprintf("client\ndev tun\nproto tcp\nremote 127.0.0.1 %d\nauth-user-pass\n<ca>\n%s</ca>\n", port, cert)
}

// With real engines and a real server: a server nobody uses is measured while another engine runs, which carries on.
func TestARealSessionIsTestedBesideTheEngine(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(web.Close)
	profile := openVPNServer(t, web.Listener.Addr().(*net.TCPAddr).Port)
	a, err := New(Config{Version: "test", WorkDir: filepath.Join(t.TempDir(), "engine"), KillSwitch: &fakeKS{}, Network: fakeNet{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.host.close)
	a.host.inbound = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}
	work := api.TunnelSpec{ID: "t3", Name: "Work", Protocol: api.ProtocolOpenVPN, Profile: profile, NeedsAuth: true, Username: "u", Password: "right"}
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), work}}
	test := func() api.TestResult {
		t.Helper()
		if err := a.Apply(s); err != nil {
			t.Fatal(err)
		}
		a.host.applyNow()
		return a.Test([]string{"t3"}, api.TestOptions{URL: "http://203.0.113.1/"})["t3"]
	}
	if got := test(); got.Error != "" {
		t.Fatalf("%+v", got)
	}
	main := a.host.eng
	if main == nil {
		t.Fatal("the engine is not running")
	}
	s.Tunnels[1].Password = "wrong"
	got := test()
	if got.Error != "Failed" || !strings.Contains(got.Detail, "refused") {
		t.Errorf("a wrong password: %+v", got)
	}
	if a.host.eng != main || !main.Status().Running {
		t.Error("the engine did not carry on")
	}
}
