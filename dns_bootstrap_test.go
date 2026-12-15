package core

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
)

// A bootstrap member's udp and tcp forms reach a resolver and bring its answer back.
func TestMemberExchangeUDPAndTCP(t *testing.T) {
	handler := mDNS.HandlerFunc(func(w mDNS.ResponseWriter, q *mDNS.Msg) {
		r := new(mDNS.Msg)
		r.SetReply(q)
		r.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.7")}}
		_ = w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*mDNS.Server{{PacketConn: pc, Handler: handler}, {Listener: ln, Handler: handler}} {
		go func() { _ = s.ActivateAndServe() }()
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	for _, typ := range []string{"udp", "tcp"} {
		ex, err := memberExchange(map[string]any{"type": typ, "server": "127.0.0.1", "server_port": port}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		q := new(mDNS.Msg)
		q.SetQuestion("server.example.", mDNS.TypeA)
		r, err := ex(ctx, q)
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if len(r.Answer) != 1 || r.Answer[0].(*mDNS.A).A.String() != "203.0.113.7" {
			t.Errorf("%s: answer %v", typ, r.Answer)
		}
	}
	if _, err := memberExchange(map[string]any{"type": "quic", "server": "1.1.1.1"}, nil); err == nil {
		t.Error("a member type the lookup can't speak must be refused, not skipped")
	}
}
