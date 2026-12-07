package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/split-route/core/supervisor/geo"
)

func TestRefreshCDNChecksTheChecksumAndKeepsTheList(t *testing.T) {
	base, err := os.ReadFile("geo/cdn.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = geo.SetCDN(base) })
	trim := bytes.TrimSpace(base)
	body := append(append([]byte{}, trim[:len(trim)-2]...), []byte(`,{"ip_cidr":["8.8.8.0/24"]}]}`)...)
	sum := sha256.Sum256(body)
	good, hits := hex.EncodeToString(sum[:]), 0
	sums := &good
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(*sums + "  " + cdnListPath + "\n"))
		case "/" + cdnListPath:
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := cdnBase
	cdnBase = srv.URL
	t.Cleanup(func() { cdnBase = old })
	dir := t.TempDir()

	bad := "0000000000000000000000000000000000000000000000000000000000000000"
	sums = &bad
	if _, err := refreshCDN(context.Background(), dir); err == nil {
		t.Fatal("a list that does not match its checksum was taken")
	}
	if _, err := os.Stat(filepath.Join(dir, cdnListFile)); err == nil {
		t.Fatal("a refused list was kept")
	}

	sums = &good
	if ok, err := refreshCDN(context.Background(), dir); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	db, _ := geo.Open()
	defer db.Close()
	if c := db.Country(netip.MustParseAddr("8.8.8.8")); c != geo.CDN {
		t.Fatalf("the new range is not applied: %q", c)
	}
	before := hits
	if ok, err := refreshCDN(context.Background(), dir); ok || err != nil || hits != before+1 {
		t.Fatalf("an unchanged list was downloaded again: %v %v, %d requests", ok, err, hits-before)
	}
	_ = geo.SetCDN(base)
	loadCDN(dir) // a restart: the kept list is applied
	if c := db.Country(netip.MustParseAddr("8.8.8.8")); c != geo.CDN {
		t.Fatalf("the kept list was not loaded at start: %q", c)
	}
}
