// Package warp makes a Cloudflare WARP account and turns its keys into the engine's WARP connection (config.Warp). Cloudflare documents
// neither the account API nor the endpoints: both are what its own apps use, and may change.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/split-route/core/config"
)

// The tunnels a device can be enrolled for. A device has one key: enrolling for the other tunnel replaces it.
const (
	WireGuard = "wireguard"
	MASQUE    = "masque"
)

const (
	apiURL     = "https://api.cloudflareclient.com/v0a4471/reg"
	maxAnswer  = 1 << 20
	masqueSNI  = "consumer-masque.cloudflareclient.com"
	masqueIP   = "162.159.198.2" // answers both HTTP versions
	wgIP       = "162.159.192.5"
	defaultMTU = 1280
)

// ErrLicense is a license key Cloudflare refused, ErrAccount an account it no longer knows.
var (
	ErrLicense = errors.New("Cloudflare refused the license key")
	ErrAccount = errors.New("Cloudflare no longer knows this WARP account")
)

// Account is a WARP device. Token is what its owner proves the account with: the engine never needs it.
type Account struct {
	ID, Token string
	Type      string // free, limited or unlimited, in Cloudflare's words
	Keys      []byte // Keys, as JSON
}

// Keys are what the connection needs of an account.
type Keys struct {
	Tunnel      string `json:"tunnel"`
	PrivateKey  string `json:"private_key"` // WireGuard's in base64, MASQUE's in PEM
	Certificate string `json:"certificate,omitempty"`
	PeerKey     string `json:"peer_key"` // WireGuard's public key, or the base64 SHA-256 of the MASQUE server's
	Reserved    []byte `json:"reserved,omitempty"`
	V4          string `json:"v4"`
	V6          string `json:"v6"`
}

type answer struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		Type string `json:"account_type"`
	} `json:"account"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
		Interface struct {
			Addresses struct{ V4, V6 string } `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// Enroll gives a (a new account when its ID is empty) fresh keys for a tunnel, after moving it to license when there is one. Agreeing to
// Cloudflare's terms is the caller's to ask for before a new account is made.
func Enroll(ctx context.Context, c *http.Client, a Account, tunnel, license string) (Account, error) {
	return enroll(ctx, c, apiURL, a, tunnel, license)
}

func enroll(ctx context.Context, c *http.Client, base string, a Account, tunnel, license string) (Account, error) {
	k, key, err := newKeys(tunnel)
	if err != nil {
		return Account{}, err
	}
	if a.ID == "" {
		// A device is made with a WireGuard key; MASQUE's replaces it below.
		_, first, err := newKeys(WireGuard)
		if err != nil {
			return Account{}, err
		}
		serial := make([]byte, 8)
		rand.Read(serial)
		var r answer
		if err := call(ctx, c, http.MethodPost, base, "", map[string]any{"key": first, "install_id": "", "fcm_token": "", "tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			"model": "PC", "serial_number": hex.EncodeToString(serial), "os_version": "", "key_type": "curve25519", "tunnel_type": WireGuard, "locale": "en_US"}, &r); err != nil {
			return Account{}, err
		}
		if r.ID == "" || r.Token == "" {
			return Account{}, errors.New("Cloudflare's answer has no account")
		}
		a = Account{ID: r.ID, Token: r.Token}
	}
	if !idRE.MatchString(a.ID) { // it becomes a part of the address
		return Account{}, ErrAccount
	}
	if license != "" {
		if err := call(ctx, c, http.MethodPut, base+"/"+a.ID+"/account", a.Token, map[string]any{"license": license}, nil); err != nil {
			return Account{}, err
		}
	}
	keyType := "curve25519"
	if tunnel == MASQUE {
		keyType = "secp256r1"
	}
	var r answer
	if err := call(ctx, c, http.MethodPatch, base+"/"+a.ID, a.Token, map[string]any{"key": key, "key_type": keyType, "tunnel_type": tunnel}, &r); err != nil {
		return Account{}, err
	}
	if len(r.Config.Peers) == 0 {
		return Account{}, errors.New("Cloudflare's answer has no server")
	}
	k.V4, k.V6, k.PeerKey = r.Config.Interface.Addresses.V4, r.Config.Interface.Addresses.V6, r.Config.Peers[0].PublicKey
	if tunnel == MASQUE {
		block, _ := pem.Decode([]byte(k.PeerKey))
		if block == nil {
			return Account{}, errors.New("Cloudflare's answer has no server key")
		}
		sum := sha256.Sum256(block.Bytes)
		k.PeerKey = base64.StdEncoding.EncodeToString(sum[:])
	} else if k.Reserved, err = base64.StdEncoding.DecodeString(r.Config.ClientID); err != nil || len(k.Reserved) != 3 {
		return Account{}, errors.New("Cloudflare's answer has no client id")
	}
	a.Type = r.Account.Type
	a.Keys, err = json.Marshal(k)
	if err != nil {
		return Account{}, err
	}
	if _, err := (Settings{Protocol: k.protocols()[0]}).Config(a.Keys); err != nil {
		return Account{}, fmt.Errorf("Cloudflare's answer isn't what was expected: %w", err)
	}
	return a, nil
}

// Info is what Cloudflare says of an account.
type Info struct {
	Type        string
	Quota, Used int64 // WARP+ data, in bytes
	Devices     int   // this one included; 0 when Cloudflare didn't say
	Created     time.Time
}

// Lookup asks for a's Info.
func Lookup(ctx context.Context, c *http.Client, a Account) (Info, error) {
	return lookup(ctx, c, apiURL, a)
}

func lookup(ctx context.Context, c *http.Client, base string, a Account) (Info, error) {
	if !idRE.MatchString(a.ID) {
		return Info{}, ErrAccount
	}
	var r struct {
		Type    string    `json:"account_type"`
		Quota   int64     `json:"quota"`
		Usage   int64     `json:"usage"`
		Created time.Time `json:"created"`
	}
	if err := call(ctx, c, http.MethodGet, base+"/"+a.ID+"/account", a.Token, nil, &r); err != nil {
		return Info{}, err
	}
	var devices []struct{}
	_ = call(ctx, c, http.MethodGet, base+"/"+a.ID+"/account/devices", a.Token, nil, &devices) // the rest is worth showing without it
	return Info{Type: r.Type, Quota: max(r.Quota, 0), Used: max(r.Usage, 0), Devices: len(devices), Created: r.Created}, nil
}

// Remove takes the device off its account, for good. One Cloudflare no longer knows is already off.
func Remove(ctx context.Context, c *http.Client, a Account) error {
	return remove(ctx, c, apiURL, a)
}

func remove(ctx context.Context, c *http.Client, base string, a Account) error {
	if !idRE.MatchString(a.ID) {
		return ErrAccount
	}
	if err := call(ctx, c, http.MethodDelete, base+"/"+a.ID, a.Token, nil, nil); !errors.Is(err, ErrAccount) {
		return err
	}
	return nil
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,64}$`)

// newKeys makes a tunnel's key pair, and its public half as the API takes it.
func newKeys(tunnel string) (k Keys, public string, err error) {
	b64 := base64.StdEncoding.EncodeToString
	k.Tunnel = tunnel
	switch tunnel {
	case WireGuard:
		p, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return k, "", err
		}
		k.PrivateKey = b64(p.Bytes())
		return k, b64(p.PublicKey().Bytes()), nil
	case MASQUE:
		p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return k, "", err
		}
		// The device shows its key as the client certificate: self-signed, naming nothing.
		cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(20, 0, 0)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &p.PublicKey, p)
		if err != nil {
			return k, "", err
		}
		private, err := x509.MarshalPKCS8PrivateKey(p)
		if err != nil {
			return k, "", err
		}
		pub, err := x509.MarshalPKIXPublicKey(&p.PublicKey)
		if err != nil {
			return k, "", err
		}
		k.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
		k.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
		return k, b64(pub), nil
	}
	return k, "", fmt.Errorf("warp: tunnel %q is not %s or %s", tunnel, WireGuard, MASQUE)
}

// call never puts the token, a key or the answer's text in an error: errors are shown and logged.
//
// What may pass (no connection, a lost answer, a busy server) is tried again, except a new account that Cloudflare may have made already.
func call(ctx context.Context, c *http.Client, method, url, token string, body, out any) error {
	for i := 1; ; i++ {
		again, err := callOnce(ctx, c, method, url, token, body, out)
		if err == nil || !again || i == tries {
			return err
		}
		select {
		case <-time.After(time.Duration(i) * pause):
		case <-ctx.Done():
			return err
		}
	}
}

const (
	tries      = 3
	tryTimeout = 10 * time.Second
)

var pause = time.Second // after the first try, and twice that after the second

func callOnce(ctx context.Context, c *http.Client, method, url, token string, body, out any) (again bool, _ error) {
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	sent := false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent = true }})
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return false, err
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, in)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "WARP for Android")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return !sent || method != http.MethodPost, fmt.Errorf("couldn't reach Cloudflare: %w", errors.Unwrap(err)) // without the address, which has the account's ID
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return method != http.MethodPost, fmt.Errorf("couldn't read Cloudflare's answer: %w", err)
	}
	switch s := resp.StatusCode; {
	case s >= 200 && s < 300:
	case method == http.MethodPut && s == http.StatusBadRequest:
		return false, ErrLicense
	case token != "" && (s == http.StatusUnauthorized || s == http.StatusForbidden || s == http.StatusNotFound):
		return false, ErrAccount
	default:
		return s == http.StatusTooManyRequests || s >= 500 && method != http.MethodPost, fmt.Errorf("Cloudflare answered %d", s)
	}
	if out == nil {
		return false, nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, errors.New("Cloudflare's answer isn't what was expected")
	}
	return false, nil
}

// Settings is how an account's keys are used.
type Settings struct {
	After    bool   // after the servers, or before them (config.Warp)
	Protocol string // wireguard, h2 or h3 (MASQUE over that HTTP version)
	MTU      int    // 0 is 1280
	// Where WARP is reached, and the server name its TLS shows (MASQUE): empty is Cloudflare's own.
	Server, ServerName string
	Port               int
}

func (k Keys) protocols() []string {
	if k.Tunnel == WireGuard {
		return []string{WireGuard}
	}
	return []string{"h2", "h3"}
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// Config is the engine's WARP connection.
func (s Settings) Config(keys []byte) (*config.Warp, error) {
	if len(keys) == 0 {
		return nil, errors.New("WARP has no account on this device: make a new one on its page")
	}
	var k Keys
	if err := json.Unmarshal(keys, &k); err != nil {
		return nil, errors.New("warp: the account's keys can't be read") // not the JSON error: it can quote a key
	}
	known := false
	for _, p := range k.protocols() {
		known = known || p == s.Protocol
	}
	if !known {
		return nil, fmt.Errorf("warp: the account has no keys for %q", s.Protocol)
	}
	if s.MTU == 0 {
		s.MTU = defaultMTU
	}
	if s.MTU < 1280 || s.MTU > 1420 { // IPv6 needs 1280; WireGuard adds 80 to every packet
		return nil, fmt.Errorf("warp: mtu %d must be 0 or from 1280 to 1420", s.MTU)
	}
	if s.Port < 0 || s.Port > 65535 {
		return nil, fmt.Errorf("warp: port %d must be 0 or from 1 to 65535", s.Port)
	}
	if s.Server != "" {
		// An address, not a name: with WARP before the servers nothing could be asked for it privately.
		if ip, err := netip.ParseAddr(s.Server); err != nil || ip.String() != s.Server || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return nil, errors.New("warp: the server must be an IP address")
		}
	}
	if s.ServerName != "" && !nameRE.MatchString(s.ServerName) {
		return nil, errors.New("warp: the server name must be a host name in lower case")
	}
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	addresses := []string{k.V4 + "/32"}
	if k.V6 != "" {
		addresses = append(addresses, k.V6+"/128")
	}
	for _, a := range addresses {
		if _, err := netip.ParsePrefix(a); err != nil {
			return nil, errors.New("warp: the account has no address")
		}
	}
	if s.Port == 0 {
		s.Port = 443
		if k.Tunnel == WireGuard {
			s.Port = 2408
		}
	}
	w := &config.Warp{After: s.After, Protocol: k.Tunnel}
	var o map[string]any
	if k.Tunnel == WireGuard {
		reserved := make([]int, len(k.Reserved)) // a []byte would be written as base64
		for i, b := range k.Reserved {
			reserved[i] = int(b)
		}
		o = map[string]any{"type": "wireguard", "mtu": s.MTU, "address": addresses, "private_key": k.PrivateKey, "peers": []any{map[string]any{
			"address": or(s.Server, wgIP), "port": s.Port, "public_key": k.PeerKey, "allowed_ips": []string{"0.0.0.0/0", "::/0"}, "reserved": reserved}}}
	} else {
		lines := func(pem string) []string { return strings.Split(strings.TrimSpace(pem), "\n") }
		headers := map[string]any{"Host": "cloudflareaccess.com", "User-Agent": ""}
		o = map[string]any{"type": "masque-client", "server": or(s.Server, masqueIP), "server_port": s.Port, "mtu": s.MTU, "address": addresses,
			"version": 3, "disable_version_fallback": true, "protocol": "cf-connect-ip", "path": "/", "headers": headers,
			"tls": map[string]any{"enabled": true, "server_name": or(s.ServerName, masqueSNI), "certificate_public_key_sha256": []string{k.PeerKey},
				"client_certificate": lines(k.Certificate), "client_key": lines(k.PrivateKey)}}
		if s.Protocol == "h2" {
			o["version"], o["http2_connect_mode"], o["capsule_include_context_id"] = 2, "plain", false
			headers["cf-connect-proto"], headers["pq-enabled"] = "cf-connect-ip", "false"
		}
	}
	var err error
	if w.Options, err = json.Marshal(o); err != nil {
		return nil, err
	}
	return w, config.CheckTunnel(w.Protocol, w.Options)
}
