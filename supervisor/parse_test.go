package supervisor

import (
	"os"
	"strings"
	"testing"
)

// A profile's sign-ins come back beside the servers, an OpenVPN server as its profile, and a locked certificate asks for its password.
func TestParseFile(t *testing.T) {
	a := &Supervisor{}
	read := func(name string) []byte {
		b, err := os.ReadFile("../importers/files/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	n, err := a.ParseFile(read("signed.mobileconfig"), "")
	if err != nil || !n.Signed || n.NeedsPassword {
		t.Fatalf("%+v, %v", n, err)
	}
	seen := map[string]bool{}
	for _, x := range n.Nodes {
		seen[x.Protocol] = true
		switch x.Protocol {
		case "openvpn":
			if !strings.HasPrefix(string(x.Options), "client\n") && !strings.Contains(string(x.Options), "\nremote ") {
				t.Errorf("not a profile: %.80s", x.Options)
			}
		case "ikev1":
			if x.Username != "ali" || strings.Contains(string(x.Options), "ali") {
				t.Errorf("%+v", x)
			}
		}
	}
	for _, p := range []string{"ikev1", "ikev2", "openvpn", "wireguard", "openconnect"} {
		if !seen[p] {
			t.Errorf("no %s server; skipped %+v", p, n.Skipped)
		}
	}
	if n, err := a.ParseFile(read("password.mobileconfig"), ""); err != nil || !n.NeedsPassword {
		t.Errorf("%+v, %v", n, err)
	}
}
