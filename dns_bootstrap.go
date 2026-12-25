package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	mDNS "github.com/miekg/dns"
	tf "github.com/sagernet/sing-box/common/tlsfragment"
	C "github.com/sagernet/sing-box/constant"

	"github.com/split-route/core/config"
)

// BootstrapLookup finds host's addresses the way the engine finds a proxy server's: config.BootstrapMembers asked in the same
// order, with the same stagger and the same block-page filter (exchangeChain), but outside the engine, so a server test resolves
// to the address the tunnel will dial. control makes every socket (nil: plain ones); while the engine runs it keeps them off the
// tun. A records first; AAAA only when the name has no A record.
func BootstrapLookup(ctx context.Context, host string, control func(network, address string, c syscall.RawConn) error) ([]netip.Addr, error) {
	members := make([]func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), 0, len(config.BootstrapMembers))
	for _, m := range config.BootstrapMembers {
		ex, err := memberExchange(m, control)
		if err != nil {
			return nil, err
		}
		members = append(members, ex)
	}
	var first error
	for _, qt := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
		q := new(mDNS.Msg)
		q.SetQuestion(mDNS.Fqdn(host), qt)
		r, err := exchangeChain(ctx, q, members, chainStagger, &bootstrapMemory)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		var ips []netip.Addr
		for _, rr := range r.Answer {
			switch a := rr.(type) {
			case *mDNS.A:
				if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
					ips = append(ips, ip)
				}
			case *mDNS.AAAA:
				if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
					ips = append(ips, ip)
				}
			}
		}
		if len(ips) > 0 {
			return ips, nil
		}
	}
	if first == nil {
		first = errors.New("dns: no address")
	}
	return nil, first
}

// bootstrapMemory is BootstrapLookup's chainMemory: the tests' lookups share it, as the engine's lookups share its chain's.
var bootstrapMemory chainMemory

// memberExchange speaks one bootstrap member's protocol (udp, tcp, tls or https, as sing-box reads the same options) with the
// standard library, fragmenting the TLS handshake when the member asks for it, as the engine's member does.
func memberExchange(m map[string]any, control func(network, address string, c syscall.RawConn) error) (func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), error) {
	typ, _ := m["type"].(string)
	server, _ := m["server"].(string)
	port, _ := m["server_port"].(int)
	var serverName string
	var fragment bool
	if t, ok := m["tls"].(map[string]any); ok {
		serverName, _ = t["server_name"].(string)
		fragment, _ = t["fragment"].(bool)
	}
	dialer := &net.Dialer{Control: control}
	dialTCP := func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil || !fragment {
			return c, err
		}
		return tf.NewConn(c, ctx, C.TLSFragmentSegment, 0)
	}
	at := func(def int) string {
		if port == 0 {
			port = def
		}
		return net.JoinHostPort(server, strconv.Itoa(port))
	}
	switch typ {
	case "udp", "tcp":
		c := &mDNS.Client{Net: typ, Dialer: dialer}
		addr := at(53)
		return func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
			r, _, err := c.ExchangeContext(ctx, q, addr)
			return r, err
		}, nil
	case "tls":
		addr := at(853)
		return func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
			raw, err := dialTCP(ctx, addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, &tls.Config{ServerName: serverName})
			defer tc.Close()
			stop := context.AfterFunc(ctx, func() { _ = tc.SetDeadline(time.Unix(1, 0)) }) // a cancelled chain member stops at once
			defer stop()
			if d, ok := ctx.Deadline(); ok {
				_ = tc.SetDeadline(d)
			}
			co := &mDNS.Conn{Conn: tc}
			if err := co.WriteMsg(q); err != nil {
				return nil, err
			}
			return co.ReadMsg()
		}, nil
	case "https":
		path, _ := m["path"].(string)
		url := "https://" + at(443) + path
		client := &http.Client{Transport: &http.Transport{
			DialContext:       func(ctx context.Context, _, addr string) (net.Conn, error) { return dialTCP(ctx, addr) },
			TLSClientConfig:   &tls.Config{ServerName: serverName},
			DisableKeepAlives: true,
		}}
		return func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
			b, err := q.Pack()
			if err != nil {
				return nil, err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("dns: the resolver answered HTTP %d", resp.StatusCode)
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			if err != nil {
				return nil, err
			}
			r := new(mDNS.Msg)
			if err := r.Unpack(body); err != nil {
				return nil, fmt.Errorf("dns: the resolver's answer isn't a DNS message: %w", err)
			}
			return r, nil
		}, nil
	}
	return nil, fmt.Errorf("dns: bootstrap member type %q isn't supported outside the engine", typ)
}
