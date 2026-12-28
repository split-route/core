//go:build with_utls

package supervisor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/split-route/core/supervisor/api"
)

// With sing-box itself: every way to make the handshake is one it takes, and a server it refuses does not keep the others from being tried.
func TestTryServersWithTheRealEngine(t *testing.T) {
	proxied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := http.ReadRequest(rw.Reader); err == nil {
			fmt.Fprint(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}
	}))
	defer proxied.Close()
	site := httptest.NewTLSServer(http.NotFoundHandler()) // TLS, but no server of ours behind it
	defer site.Close()
	port := func(s *httptest.Server) string {
		u, _ := url.Parse(s.URL)
		return u.Port()
	}
	a, err := New(Config{Version: "test", WorkDir: filepath.Join(t.TempDir(), "engine"), KillSwitch: &fakeKS{}, Network: fakeNet{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.host.close)
	works := func(id string) api.TunnelSpec {
		return api.TunnelSpec{ID: id, Name: id, Protocol: "http", Options: []byte(`{"type":"http","server":"127.0.0.1","server_port":` + port(proxied) + `}`)}
	}
	vless := func(id, tls string) api.TunnelSpec {
		s := proxy(id, id)
		s.Options = []byte(`{"type":"vless","server":"127.0.0.1","server_port":` + port(site) + `,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4","tls":{"enabled":true,"insecure":true` + tls + `}}`)
		return s
	}
	s := api.Snapshot{TLSFragment: true, Tunnels: []api.TunnelSpec{works("w1"), vless("own", ""), vless("try-fragment", `,"fragment":true`), vless("try-record", `,"record_fragment":true`),
		vless("bad", `,"min_version":"9.9"`), vless("try-whole", `,"fragment":false`), vless("try-chrome", `,"utls":{"enabled":true,"fingerprint":"chrome"}`), works("w2")}}
	var ids []string
	for _, x := range s.Tunnels {
		ids = append(ids, x.ID)
	}
	got := map[string]api.TestResult{}
	if err := a.TryServers(context.Background(), s, ids, func(id string, r api.TestResult) {
		if _, twice := got[id]; twice {
			t.Errorf("%s came twice", id)
		}
		got[id] = r
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		t.Logf("%s: %+v", id, got[id])
		if r, ok := got[id]; !ok || (r.Error == "") != (id == "w1" || id == "w2") {
			t.Errorf("%s: %+v, %v", id, r, ok)
		}
	}
}
