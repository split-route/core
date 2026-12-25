package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cloudflare answers like the account API.
func cloudflare(t *testing.T, seen *[]string) string {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&p.PublicKey)
	server := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		*seen = append(*seen, r.Method+" "+r.URL.Path+" "+in["tunnel_type"]+in["license"])
		if r.Method != http.MethodPost && r.Header.Get("Authorization") != "Bearer secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if in["license"] == "bad" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/devices") {
			w.Write([]byte(`[{"id":"dev-1"},{"id":"dev-2"}]`))
			return
		}
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"account_type":"limited","quota":10000000000,"usage":5,"created":"2026-12-24T13:39:56.155284Z"}`))
			return
		}
		key := "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
		if in["tunnel_type"] == MASQUE {
			key = server
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "dev-1", "token": "secret-token", "account": map[string]any{"account_type": "free"},
			"config": map[string]any{"client_id": "AQID", "peers": []any{map[string]any{"public_key": key}}, "interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2606:4700:110::2"}}}})
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestEnrollMakesAnAccountAndBothTunnelsKeys(t *testing.T) {
	var seen []string
	url := cloudflare(t, &seen)
	a, err := enroll(context.Background(), http.DefaultClient, url, Account{}, MASQUE, "")
	if err != nil || a.ID != "dev-1" || a.Token != "secret-token" || a.Type != "free" {
		t.Fatalf("%+v %v", a, err)
	}
	var k Keys
	json.Unmarshal(a.Keys, &k)
	if _, err := tls.X509KeyPair([]byte(k.Certificate), []byte(k.PrivateKey)); err != nil {
		t.Errorf("the certificate isn't the key's: %v", err)
	}
	for _, p := range []string{"h2", "h3"} {
		if w, err := (Settings{Protocol: p, After: true}).Config(a.Keys); err != nil || !w.After || w.Protocol != MASQUE {
			t.Errorf("%s: %+v %v", p, w, err)
		}
	}
	if _, err := (Settings{Protocol: WireGuard}).Config(a.Keys); err == nil {
		t.Error("MASQUE's keys were taken for WireGuard")
	}
	// The same account, moved to a license and to WireGuard.
	b, err := enroll(context.Background(), http.DefaultClient, url, a, WireGuard, "good")
	if err != nil || b.ID != a.ID {
		t.Fatalf("%+v %v", b, err)
	}
	w, err := (Settings{Protocol: WireGuard, Server: "162.159.193.1", Port: 500, MTU: 1400}).Config(b.Keys)
	if err != nil || !strings.Contains(string(w.Options), `"reserved":[1,2,3]`) || !strings.Contains(string(w.Options), `"port":500`) {
		t.Errorf("%s %v", w.Options, err)
	}
	want := "POST / wireguard|PATCH /dev-1 masque|PUT /dev-1/account good|PATCH /dev-1 wireguard"
	if got := strings.Join(seen, "|"); got != want {
		t.Errorf("calls\n%s\nwant\n%s", got, want)
	}
}

func TestEnrollSaysWhatWasRefusedAndNeverTheToken(t *testing.T) {
	var seen []string
	url := cloudflare(t, &seen)
	if _, err := enroll(context.Background(), http.DefaultClient, url, Account{ID: "dev-1", Token: "secret-token"}, MASQUE, "bad"); !errors.Is(err, ErrLicense) {
		t.Error(err)
	}
	if _, err := enroll(context.Background(), http.DefaultClient, url, Account{ID: "dev-1", Token: "old-token"}, MASQUE, ""); !errors.Is(err, ErrAccount) {
		t.Error(err)
	}
	if _, err := enroll(context.Background(), http.DefaultClient, url, Account{ID: "../x", Token: "t"}, MASQUE, ""); !errors.Is(err, ErrAccount) {
		t.Error(err)
	}
	_, err := enroll(context.Background(), http.DefaultClient, "http://127.0.0.1:1", Account{ID: "dev-1", Token: "secret-token"}, MASQUE, "")
	if err == nil || strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "dev-1") {
		t.Error(err)
	}
}

func TestRequestsAreTriedAgainButNeverMakeTwoAccounts(t *testing.T) {
	pause = time.Millisecond
	var reads, posts atomic.Int32 // the server answers on goroutines of its own
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := &reads
		if r.Method == http.MethodPost {
			n = &posts
		}
		if n.Add(1) < 3 {
			panic(http.ErrAbortHandler) // the answer is lost
		}
		w.Write([]byte(`{"account_type":"free"}`))
	}))
	defer s.Close()
	c := s.Client()
	if i, err := lookup(context.Background(), c, s.URL, Account{ID: "dev-1", Token: "t"}); err != nil || i.Type != "free" {
		t.Error(i, err)
	}
	if _, err := enroll(context.Background(), c, s.URL, Account{}, MASQUE, ""); err == nil || posts.Load() != 1 {
		t.Error("asked for", posts.Load(), "accounts,", err)
	}
	var dials atomic.Int32
	broken := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no way out")
	}}}
	if _, err := enroll(context.Background(), broken, s.URL, Account{}, MASQUE, ""); err == nil || dials.Load() != tries {
		t.Error("nothing was sent, so it is safe to try again:", dials.Load(), err)
	}
}

func TestAnAccountIsLookedUpAndRemoved(t *testing.T) {
	var seen []string
	url := cloudflare(t, &seen)
	a := Account{ID: "dev-1", Token: "secret-token"}
	i, err := lookup(context.Background(), http.DefaultClient, url, a)
	if err != nil || i.Type != "limited" || i.Quota != 1e10 || i.Used != 5 || i.Devices != 2 || i.Created.Year() != 2026 {
		t.Errorf("%+v %v", i, err)
	}
	if err := remove(context.Background(), http.DefaultClient, url, a); err != nil || !strings.HasPrefix(seen[len(seen)-1], "DELETE /dev-1 ") {
		t.Error(seen, err)
	}
	gone := Account{ID: "dev-1", Token: "old-token"}
	if _, err := lookup(context.Background(), http.DefaultClient, url, gone); !errors.Is(err, ErrAccount) {
		t.Error(err)
	}
	if err := remove(context.Background(), http.DefaultClient, url, gone); err != nil {
		t.Error("one that is gone is already off:", err)
	}
	if err := remove(context.Background(), http.DefaultClient, url, Account{ID: "../x"}); !errors.Is(err, ErrAccount) {
		t.Error(err)
	}
}

func TestSettingsAreChecked(t *testing.T) {
	var seen []string
	a, err := enroll(context.Background(), http.DefaultClient, cloudflare(t, &seen), Account{}, MASQUE, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []Settings{{}, {Protocol: "h2", MTU: 1000}, {Protocol: "h2", MTU: 1500}, {Protocol: "h2", Port: -1}, {Protocol: "h2", Server: "warp.example.com"},
		{Protocol: "h2", Server: "127.0.0.1"}, {Protocol: "h2", Server: "fe80::1%en0"}, {Protocol: "h2", ServerName: "a b"}} {
		if _, err := s.Config(a.Keys); err == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
	if _, err := (Settings{Protocol: "h2"}).Config([]byte(`{"private_key":"secret`)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Error(err)
	}
}
