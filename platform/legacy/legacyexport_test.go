//go:build darwin || linux

package legacy

import (
	"os"
	"path/filepath"
	"testing"
)

const testProfile = "client\ndev tun\nremote vpn.example.com 443 tcp\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"

func TestLegacyExportReadsTheRootOnlyFiles(t *testing.T) {
	a := newInstall(t)
	mk := func(rel, body string) {
		p := filepath.Join(a.StateDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mk("tunnels/1/profile.ovpn", testProfile)
	mk("tunnels/2/options.json", `{"type":"vless"}`)
	mk("tunnels/net-1.json", "{}")
	mk("subscriptions/1/url", "https://example.com/sub?token=abc\n")
	mk("subscriptions/1/info.json", `{"upload":1,"download":2,"total":3}`)
	l, err := a.Export()
	if err != nil {
		t.Fatal(err)
	}
	if l.Tunnels["1"].Profile != testProfile || l.Tunnels["2"].Options != `{"type":"vless"}` || len(l.Tunnels) != 2 {
		t.Errorf("tunnels = %+v", l.Tunnels)
	}
	if s := l.Subscriptions["1"]; s.URL != "https://example.com/sub?token=abc" || s.Usage == nil || s.Usage.Total != 3 {
		t.Errorf("subscriptions = %+v", l.Subscriptions)
	}
	if _, err := os.Stat(filepath.Join(a.StateDir, "tunnels/1/profile.ovpn")); err != nil {
		t.Error("the export deleted the old file")
	}
}
