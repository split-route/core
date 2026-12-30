package api

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	corestatus "github.com/split-route/core/status"
	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

type fake struct {
	Backend
	applied  *Snapshot
	answered Credentials
	ended    []string
	err      error
}

func (f *fake) Status() Status { return Status{Version: "x", BootID: "b1", APIRev: APIRevision} }
func (f *fake) Apply(s Snapshot) error {
	f.applied = &s
	return f.err
}
func (f *fake) Answer(_ string, c Credentials) error { f.answered = c; return f.err }
func (f *fake) Logs() []LogLine                      { return []LogLine{{At: time.UnixMilli(7), Text: "a"}} }
func (f *fake) CanonEntries(l []string) []Canon {
	return []Canon{{Line: l[0], Entry: strings.ToLower(l[0])}}
}
func (f *fake) Traffic(int64) (Traffic, bool) { return Traffic{}, false }
func (f *fake) Usage(since int64) ([]UsageEntry, bool) {
	return []UsageEntry{{UsageKey: UsageKey{Slot: since, App: "/a", Site: "example.com", Tunnel: "de"}, Up: 1, Down: 2}}, true
}
func (f *fake) Connections(since int64) ([]corestatus.Connection, bool) {
	return []corestatus.Connection{
		{ID: "1", Host: "a.example", Port: 443, Rule: "list", List: "Near", Direct: true, Up: since, Down: 2, Started: time.UnixMilli(5)},
		{ID: "2", Tunnel: "t", Started: time.UnixMilli(5), Closed: time.UnixMilli(9)},
	}, true
}
func (f *fake) Blocked(since int64) []corestatus.Blocked {
	return []corestatus.Blocked{{ID: "b", Network: "udp", Host: "ads.example", Address: "192.0.2.1", Port: 53, App: "/x", Protocol: "quic", Rule: "list", List: "Ads", Count: since, First: time.UnixMilli(5), Last: time.UnixMilli(9)}}
}
func (f *fake) CloseConnections(ids []string) { f.ended = ids }

func TestConnectionsOverTheWire(t *testing.T) {
	f := &fake{}
	c, _ := dial(t, f)
	r, err := c.Connections(context.Background(), &pb.ConnectionsRequest{ClosedSinceMs: 7})
	if err != nil || !r.GetRunning() || r.GetNowMs() == 0 || len(r.GetConnections()) != 2 {
		t.Fatalf("%v, %v", r, err)
	}
	a, b := r.GetConnections()[0], r.GetConnections()[1]
	if a.GetHost() != "a.example" || a.GetPort() != 443 || a.GetList() != "Near" || !a.GetDirect() || a.GetUp() != 7 || a.GetDown() != 2 || a.GetStartedMs() != 5 || a.GetClosedMs() != 0 {
		t.Errorf("open: %v", a)
	}
	if b.GetTunnel() != "t" || b.GetClosedMs() != 9 {
		t.Errorf("closed: %v", b)
	}
	if len(r.GetBlocked()) != 1 {
		t.Fatalf("blocked: %v", r.GetBlocked())
	}
	x := r.GetBlocked()[0]
	if x.GetId() != "b" || x.GetNetwork() != "udp" || x.GetHost() != "ads.example" || x.GetAddress() != "192.0.2.1" || x.GetPort() != 53 || x.GetApp() != "/x" ||
		x.GetProtocol() != "quic" || x.GetRule() != "list" || x.GetList() != "Ads" || x.GetCount() != 7 || x.GetFirstMs() != 5 || x.GetLastMs() != 9 {
		t.Errorf("blocked: %v", x)
	}
	if _, err := c.CloseConnections(context.Background(), &pb.CloseConnectionsRequest{Ids: []string{"1"}}); err != nil || len(f.ended) != 1 {
		t.Errorf("closing: %v, %v", f.ended, err)
	}
}

func dial(t *testing.T, b Backend) (pb.SupervisorClient, pb.ToolsClient) {
	t.Helper()
	ln := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(ServerOptions()...)
	Register(srv, b)
	go srv.Serve(ln)
	t.Cleanup(srv.Stop)
	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return ln.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(MaxMessage), grpc.MaxCallRecvMsgSize(MaxMessage)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return pb.NewSupervisorClient(cc), pb.NewToolsClient(cc)
}

func code(err error) codes.Code { return status.Code(err) }

func TestStatusCarriesTheAPIRevision(t *testing.T) {
	c, _ := dial(t, &fake{})
	r, err := c.Status(context.Background(), &pb.StatusRequest{})
	if err != nil || r.GetBootId() != "b1" || int(r.GetApiRev()) != APIRevision {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestLogsSayWhenEachLineWas(t *testing.T) {
	c, _ := dial(t, &fake{})
	r, err := c.Logs(context.Background(), &pb.LogsRequest{})
	if err != nil || len(r.GetLines()) != 1 || r.GetLines()[0] != "a" || len(r.GetAtMs()) != 1 || r.GetAtMs()[0] != 7 {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestApply(t *testing.T) {
	f := &fake{}
	c, _ := dial(t, f)
	ctx := context.Background()
	if _, err := c.Apply(ctx, &pb.ApplyRequest{}); code(err) != codes.InvalidArgument {
		t.Errorf("no snapshot: %v", err)
	}
	// Invalid: refused before the backend, and the backend is never reached.
	bad := &pb.Snapshot{Tunnels: []*pb.TunnelSpec{{Id: "../x", Name: "n", Protocol: "vless", Options: []byte(`{}`)}}}
	if _, err := c.Apply(ctx, &pb.ApplyRequest{Snapshot: bad}); code(err) != codes.InvalidArgument || f.applied != nil {
		t.Errorf("bad id: %v, applied %v", err, f.applied)
	}
	// A port that doesn't fit uint16 must not wrap into a valid one.
	wrap := &pb.Snapshot{Lists: []*pb.ListSpec{{Name: "l", Action: "direct", Format: "rules", Rules: &pb.RuleSpec{Port: []uint32{65536 + 443}}}}}
	if _, err := c.Apply(ctx, &pb.ApplyRequest{Snapshot: wrap}); code(err) != codes.InvalidArgument || f.applied != nil {
		t.Errorf("wrapping port: %v", err)
	}
	ok := &pb.Snapshot{Vpn: true, KillSwitch: true, KillSwitchFrom: []string{"100.92.0.7"}, BlockIpv6: true, Dns: &pb.DnsSpec{Server: "9.9.9.9"}, Tun: &pb.TunSpec{Mtu: 1400},
		Tunnels: []*pb.TunnelSpec{{Id: "t1", Name: "a", Protocol: "vless", Options: []byte(`{"server":"x"}`), Password: "pw"}}}
	if _, err := c.Apply(ctx, &pb.ApplyRequest{Snapshot: ok}); err != nil {
		t.Fatal(err)
	}
	if f.applied == nil || !f.applied.VPN || !f.applied.KillSwitch || !f.applied.BlockIPv6 || f.applied.DNS.Server != "9.9.9.9" ||
		len(f.applied.KillSwitchFrom) != 1 || f.applied.Tun.MTU != 1400 || f.applied.Tunnels[0].Password != "pw" || string(f.applied.Tunnels[0].Options) != `{"server":"x"}` {
		t.Errorf("the snapshot changed on the way: %+v", f.applied)
	}
}

// A server that is WARP gets its protocol and options from the account's keys; keys that make no connection refuse the snapshot.
func TestApplyWarpServer(t *testing.T) {
	f := &fake{}
	c, _ := dial(t, f)
	keys := []byte(`{"tunnel":"wireguard","private_key":"QCAtMbFsY0xM0xqWq0dfWlBOvYJxLXmGVkFxXQAAAEA=","peer_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","reserved":"AQID","v4":"172.16.0.2","v6":"2606:4700:110::2"}`)
	snap := func(w *pb.WarpSpec) *pb.ApplyRequest {
		return &pb.ApplyRequest{Snapshot: &pb.Snapshot{Selected: "warp", Tunnels: []*pb.TunnelSpec{{Id: "warp", Name: "WARP", Protocol: "warp", Warp: w}}}}
	}
	if _, err := c.Apply(context.Background(), snap(&pb.WarpSpec{Protocol: "wireguard", Keys: keys, Server: "162.159.193.1", Port: 500})); err != nil {
		t.Fatal(err)
	}
	if s := f.applied.Tunnels[0]; !s.Warp || s.Protocol != "wireguard" || !strings.Contains(string(s.Options), `"address":"162.159.193.1"`) {
		t.Errorf("%+v", s)
	}
	for _, w := range []*pb.WarpSpec{{Protocol: "h2", Keys: keys}, {Protocol: "wireguard"}, nil} {
		if _, err := c.Apply(context.Background(), snap(w)); err == nil || strings.Contains(err.Error(), "QCAtMb") {
			t.Errorf("%v: %v", w, err)
		}
	}
}

// A real snapshot passes grpc's 4 MB default.
func TestApplyBigSnapshot(t *testing.T) {
	f := &fake{}
	c, _ := dial(t, f)
	snap := &pb.Snapshot{Lists: []*pb.ListSpec{{Name: "big", Action: "block", Format: "import", Text: strings.Repeat("example.com\n", 1<<20)}}} // 12 MB
	if _, err := c.Apply(context.Background(), &pb.ApplyRequest{Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	if len(f.applied.Lists[0].Text) != 12<<20 {
		t.Error("the list text was cut")
	}
}

// Errors never echo the request: it holds passwords.
func TestErrorsDoNotEchoCredentials(t *testing.T) {
	f := &fake{err: errors.New("no such tunnel")}
	c, _ := dial(t, f)
	_, err := c.Answer(context.Background(), &pb.AnswerRequest{Id: "t1", Username: "alice", Password: "hunter2"})
	if code(err) != codes.FailedPrecondition || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "alice") {
		t.Errorf("%v", err)
	}
	if f.answered.Pass != "hunter2" || !f.answered.HaveAuth {
		t.Errorf("the credentials did not arrive: %+v", f.answered)
	}
	if _, err := c.Answer(context.Background(), &pb.AnswerRequest{}); code(err) != codes.InvalidArgument {
		t.Errorf("no id: %v", err)
	}
}

func TestTestOptionsAreValidated(t *testing.T) {
	c, _ := dial(t, &fake{})
	for _, r := range []*pb.TestRequest{{Method: "ping"}, {Url: "ftp://example.com"}, {Url: "http://u:p@example.com"}} {
		if _, err := c.Test(context.Background(), r); code(err) != codes.InvalidArgument {
			t.Errorf("%+v: %v", r, err)
		}
	}
}

func TestUsage(t *testing.T) {
	c, _ := dial(t, &fake{})
	r, err := c.Usage(context.Background(), &pb.UsageRequest{SinceSlot: 7})
	if err != nil || !r.GetRecording() || len(r.GetEntries()) != 1 {
		t.Fatalf("%v %v", r, err)
	}
	if e := r.GetEntries()[0]; e.GetSlot() != 7 || e.GetApp() != "/a" || e.GetSite() != "example.com" || e.GetTunnel() != "de" || e.GetDirect() || e.GetUp() != 1 || e.GetDown() != 2 {
		t.Errorf("%v", e)
	}
}

func TestTrafficOffAndLimits(t *testing.T) {
	c, _ := dial(t, &fake{})
	r, err := c.Traffic(context.Background(), &pb.TrafficRequest{})
	if err != nil || r.GetRecording() {
		t.Errorf("recording off: %+v, %v", r, err)
	}
	ids := make([]string, MaxLocateIDs+1)
	if _, err := c.ServerCountries(context.Background(), &pb.ServerCountriesRequest{Ids: ids}); code(err) != codes.InvalidArgument {
		t.Errorf("too many ids: %v", err)
	}
}

func TestTools(t *testing.T) {
	_, tools := dial(t, &fake{})
	r, err := tools.CanonEntries(context.Background(), &pb.CanonEntriesRequest{Lines: []string{"A.COM"}})
	if err != nil || r.GetCanon()[0].GetEntry() != "a.com" {
		t.Errorf("%+v, %v", r, err)
	}
	if _, err := tools.CheckRules(context.Background(), &pb.CheckRulesRequest{}); code(err) != codes.InvalidArgument {
		t.Errorf("no rules: %v", err)
	}
}
