package api

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
	"github.com/split-route/core/warp"
)

// MaxMessage bounds one message either way: a snapshot carries every list's entries (release lists run to a few MB of text
// each) and imported rule-sets. grpc-go's default is 4 MB, which a real snapshot can pass. The app's client must set the same.
const MaxMessage = 64 << 20

// HeartbeatEvery is how often Watch sends a heartbeat when nothing else went out, so the client can tell a quiet service from a
// dead link.
const HeartbeatEvery = 15 * time.Second

// ServerOptions are the options every server of this API needs. Pass them to grpc.NewServer, with the transport credentials
// of the platform (see platform/ipc: the peer of a local socket is authenticated there, not here).
func ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{grpc.MaxRecvMsgSize(MaxMessage), grpc.MaxSendMsgSize(MaxMessage)}
}

// Register serves b on s. It is independent of how s listens: a socket for a daemon, an in-process pipe for a mobile VPN
// service.
//
// Errors carry the backend's message and never any field of the request: a request holds passwords.
func Register(s grpc.ServiceRegistrar, b Backend) {
	pb.RegisterSupervisorServer(s, &supervisorServer{b: b})
	pb.RegisterToolsServer(s, &toolsServer{b: b})
}

// fail turns a backend or validation error into a gRPC status. InvalidArgument is for what the caller sent, the rest is
// FailedPrecondition (the service couldn't do it now).
func fail(code codes.Code, err error) error { return status.Error(code, err.Error()) }

type supervisorServer struct {
	pb.UnimplementedSupervisorServer
	b Backend
}

func (s *supervisorServer) Status(context.Context, *pb.StatusRequest) (*pb.StatusResponse, error) {
	return statusToPB(s.b.Status()), nil
}

func (s *supervisorServer) Apply(_ context.Context, r *pb.ApplyRequest) (*pb.ApplyResponse, error) {
	if r.GetSnapshot() == nil {
		return nil, status.Error(codes.InvalidArgument, "apply needs a snapshot")
	}
	// Apply validates the snapshot again (the supervisor never trusts its caller); this one gives the caller the
	// InvalidArgument code.
	snap, err := snapshotFromPB(r.GetSnapshot())
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	if err := snap.Validate(); err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	if err := s.b.Apply(snap); err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.ApplyResponse{}, nil
}

func (s *supervisorServer) Answer(_ context.Context, r *pb.AnswerRequest) (*pb.AnswerResponse, error) {
	if r.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "answer needs a tunnel id")
	}
	c := Credentials{User: r.GetUsername(), Pass: r.GetPassword(), HaveAuth: r.GetUsername() != "" || r.GetPassword() != ""}
	if err := s.b.Answer(r.GetId(), c); err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.AnswerResponse{}, nil
}

func (s *supervisorServer) Test(_ context.Context, r *pb.TestRequest) (*pb.TestResponse, error) {
	o := TestOptions{Method: r.GetMethod(), URL: r.GetUrl(), TimeoutMS: int(r.GetTimeoutMs())}
	if err := o.Validate(); err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	out := &pb.TestResponse{Results: map[string]*pb.TestResult{}}
	for id, t := range s.b.Test(r.GetIds(), o) {
		out.Results[id] = &pb.TestResult{Ms: int32(t.MS), Error: t.Error, Detail: t.Detail}
	}
	return out, nil
}

func (s *supervisorServer) ServerCountries(_ context.Context, r *pb.ServerCountriesRequest) (*pb.ServerCountriesResponse, error) {
	if len(r.GetIds()) > MaxLocateIDs {
		return nil, status.Errorf(codes.InvalidArgument, "server_country takes at most %d ids", MaxLocateIDs)
	}
	return &pb.ServerCountriesResponse{Countries: s.b.ServerCountries(r.GetIds())}, nil
}

func (s *supervisorServer) Traffic(_ context.Context, r *pb.TrafficRequest) (*pb.TrafficResponse, error) {
	t, ok := s.b.Traffic(r.GetSinceBucket())
	if !ok {
		return &pb.TrafficResponse{}, nil
	}
	if r.GetSinceSpeedMs() > 0 {
		t.Speeds = s.b.Speeds(r.GetSinceSpeedMs())
	}
	return trafficToPB(t), nil
}

func (s *supervisorServer) Logs(context.Context, *pb.LogsRequest) (*pb.LogsResponse, error) {
	out := &pb.LogsResponse{}
	for _, x := range s.b.Logs() {
		out.Lines, out.AtMs = append(out.Lines, x.Text), append(out.AtMs, x.At.UnixMilli())
	}
	return out, nil
}

func (s *supervisorServer) Usage(_ context.Context, r *pb.UsageRequest) (*pb.UsageResponse, error) {
	list, on := s.b.Usage(r.GetSinceSlot())
	out := &pb.UsageResponse{Recording: on, Entries: make([]*pb.UsageEntry, len(list))}
	for i, u := range list {
		out.Entries[i] = &pb.UsageEntry{Slot: u.Slot, App: u.App, Site: u.Site, Direct: u.Direct, Pooled: u.Pooled, Tunnel: u.Tunnel, Up: u.Up, Down: u.Down}
	}
	return out, nil
}

func (s *supervisorServer) Connections(_ context.Context, r *pb.ConnectionsRequest) (*pb.ConnectionsResponse, error) {
	now := time.Now().UnixMilli() // before the read, so nothing that closes meanwhile is missed by the next call
	cs, running := s.b.Connections(r.GetClosedSinceMs())
	out := &pb.ConnectionsResponse{Running: running, NowMs: now, Connections: make([]*pb.Connection, len(cs))}
	for i, c := range cs {
		p := &pb.Connection{Id: c.ID, Network: c.Network, Host: c.Host, Address: c.Address, Port: uint32(c.Port), Source: c.Source, App: c.App,
			Protocol: c.Protocol, Rule: c.Rule, List: c.List, Direct: c.Direct, Tunnel: c.Tunnel, Pooled: c.Pooled, Up: c.Up, Down: c.Down,
			StartedMs: c.Started.UnixMilli()}
		if !c.Closed.IsZero() {
			p.ClosedMs = c.Closed.UnixMilli()
		}
		out.Connections[i] = p
	}
	for _, b := range s.b.Blocked(r.GetClosedSinceMs()) {
		out.Blocked = append(out.Blocked, blockedToPB(b))
	}
	return out, nil
}

func (s *supervisorServer) CloseConnections(_ context.Context, r *pb.CloseConnectionsRequest) (*pb.CloseConnectionsResponse, error) {
	s.b.CloseConnections(r.GetIds())
	return &pb.CloseConnectionsResponse{}, nil
}

func (s *supervisorServer) RouteTest(_ context.Context, r *pb.RouteTestRequest) (*pb.RouteResult, error) {
	rr, err := s.b.RouteTest(r.GetQuery())
	if err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.RouteResult{Kind: rr.Kind, List: rr.List, Action: string(rr.Action), Tunnel: rr.Tunnel, Notes: rr.Notes, Address: rr.Address, Unresolved: rr.Unresolved}, nil
}

func (s *supervisorServer) RunLatency(context.Context, *pb.RunLatencyRequest) (*pb.RunLatencyResponse, error) {
	s.b.RunLatency()
	return &pb.RunLatencyResponse{}, nil
}

func (s *supervisorServer) ExitIp(context.Context, *pb.ExitIpRequest) (*pb.ExitIpResponse, error) {
	e, err := s.b.ExitIP()
	if err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.ExitIpResponse{Ip: e.IP, Country: e.Country, Provider: e.Provider, Asn: e.ASN}, nil
}

func (s *supervisorServer) DirectIp(ctx context.Context, _ *pb.DirectIpRequest) (*pb.ExitIpResponse, error) {
	lt, ok := s.b.(LineTester)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this service does not look up the direct address")
	}
	e, err := lt.DirectIP(ctx)
	if err != nil {
		return nil, fail(codes.Unavailable, err)
	}
	return &pb.ExitIpResponse{Ip: e.IP, Country: e.Country, Provider: e.Provider, Asn: e.ASN}, nil
}

func (s *supervisorServer) WarpAccount(ctx context.Context, r *pb.WarpAccountRequest) (*pb.WarpAccountResponse, error) {
	we, ok := s.b.(WarpEnroller)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this service has no WARP")
	}
	a, err := we.WarpAccount(ctx, warp.Account{ID: r.GetId(), Token: r.GetToken()}, r.GetTunnel(), r.GetLicense())
	if err != nil {
		return nil, warpFail(err)
	}
	return &pb.WarpAccountResponse{Id: a.ID, Token: a.Token, Type: a.Type, Keys: a.Keys}, nil
}

func warpFail(err error) error {
	switch {
	case errors.Is(err, warp.ErrLicense):
		return fail(codes.InvalidArgument, err)
	case errors.Is(err, warp.ErrAccount):
		return fail(codes.NotFound, err)
	}
	return fail(codes.Unavailable, err)
}

func (s *supervisorServer) WarpInfo(ctx context.Context, r *pb.WarpInfoRequest) (*pb.WarpInfoResponse, error) {
	we, ok := s.b.(WarpEnroller)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this service has no WARP")
	}
	i, err := we.WarpInfo(ctx, warp.Account{ID: r.GetId(), Token: r.GetToken()})
	if err != nil {
		return nil, warpFail(err)
	}
	return &pb.WarpInfoResponse{Type: i.Type, Quota: i.Quota, Used: i.Used, Devices: int32(min(i.Devices, 1000)), CreatedMs: max(i.Created.UnixMilli(), 0)}, nil
}

func (s *supervisorServer) WarpRemove(ctx context.Context, r *pb.WarpRemoveRequest) (*pb.WarpRemoveResponse, error) {
	we, ok := s.b.(WarpEnroller)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this service has no WARP")
	}
	if err := we.WarpRemove(ctx, warp.Account{ID: r.GetId(), Token: r.GetToken()}); err != nil {
		return nil, warpFail(err)
	}
	return &pb.WarpRemoveResponse{}, nil
}

func (s *supervisorServer) WarpScan(r *pb.WarpScanRequest, st grpc.ServerStreamingServer[pb.WarpScanEvent]) error {
	f, ok := s.b.(Finder)
	if !ok {
		return status.Error(codes.Unimplemented, "this service does not search for a WARP address")
	}
	ctx, cancel := context.WithCancel(st.Context())
	defer cancel()
	var sendErr error
	err := f.WarpScan(ctx, r.GetKeys(), r.GetServerName(), func(p WarpPlace) { // one at a time
		if sendErr != nil {
			return
		}
		if sendErr = st.Send(&pb.WarpScanEvent{Done: int32(p.Done), Total: int32(p.Total), Protocol: p.Protocol, Server: p.Server, Port: uint32(p.Port), Ms: int32(p.MS)}); sendErr != nil {
			cancel()
		}
	})
	if sendErr != nil {
		return sendErr
	}
	if err != nil {
		return fail(codes.FailedPrecondition, err)
	}
	return nil
}

func (s *supervisorServer) CheckNetwork(ctx context.Context, _ *pb.CheckNetworkRequest) (*pb.CheckNetworkResponse, error) {
	f, ok := s.b.(Finder)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this service does not check the network")
	}
	n := f.CheckNetwork(ctx)
	return &pb.CheckNetworkResponse{Network: n.Network, Internet: n.Internet, Dns: n.DNS, Portal: n.Portal, ClockOffSec: int64(n.ClockOff / time.Second)}, nil
}

func (s *supervisorServer) TryServers(r *pb.TryServersRequest, st grpc.ServerStreamingServer[pb.TestEvent]) error {
	t, ok := s.b.(ServerTrier)
	if !ok {
		return status.Error(codes.Unimplemented, "this service does not try servers")
	}
	snap, err := snapshotFromPB(&pb.Snapshot{Tunnels: r.GetTunnels(), TlsFingerprint: r.GetTlsFingerprint(), TlsFragment: r.GetTlsFragment(), TlsRecordFragment: r.GetTlsRecordFragment()})
	if err == nil {
		err = snap.Validate()
	}
	if err == nil && len(r.GetIds()) > MaxTries {
		err = fmt.Errorf("%d servers to try; the limit is %d", len(r.GetIds()), MaxTries)
	}
	if err != nil {
		return fail(codes.InvalidArgument, err)
	}
	ctx, cancel := context.WithCancel(st.Context())
	defer cancel()
	var sendErr error
	err = t.TryServers(ctx, snap, r.GetIds(), func(id string, t TestResult) {
		if sendErr != nil {
			return
		}
		if sendErr = st.Send(&pb.TestEvent{Id: id, Result: &pb.TestResult{Ms: int32(t.MS), Error: t.Error, Detail: t.Detail}}); sendErr != nil {
			cancel()
		}
	})
	if sendErr != nil {
		return sendErr
	}
	if err != nil {
		return fail(codes.FailedPrecondition, err)
	}
	return nil
}

func (s *supervisorServer) SpeedTest(_ *pb.SpeedTestRequest, st grpc.ServerStreamingServer[pb.SpeedTestEvent]) error {
	lt, ok := s.b.(LineTester)
	if !ok {
		return status.Error(codes.Unimplemented, "this service does not test the speed")
	}
	ctx, cancel := context.WithCancel(st.Context())
	defer cancel()
	var sendErr error
	err := lt.SpeedTest(ctx, func(r SpeedResult) {
		if sendErr != nil {
			return
		}
		e := &pb.SpeedTestEvent{Phase: r.Phase, Progress: r.Progress, PingMs: r.PingMS, JitterMs: r.JitterMS, DownPingMs: r.DownPingMS, UpPingMs: r.UpPingMS, Down: r.Down, Up: r.Up,
			Used: r.Used, Place: r.Place, Provider: r.Provider, Tunnel: r.Tunnel, Direct: r.Direct}
		if r.Loss >= 0 {
			e.LossPercent = &r.Loss
		}
		if sendErr = st.Send(e); sendErr != nil {
			cancel() // the client is gone: stop using its data
		}
	})
	if sendErr != nil {
		return sendErr
	}
	if err != nil {
		return fail(codes.Unavailable, err)
	}
	return nil
}

func (s *supervisorServer) Restart(context.Context, *pb.RestartRequest) (*pb.RestartResponse, error) {
	if err := s.b.Restart(); err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.RestartResponse{}, nil
}

type toolsServer struct {
	pb.UnimplementedToolsServer
	b Backend
}

func (t *toolsServer) CheckProfile(_ context.Context, r *pb.CheckProfileRequest) (*pb.TunnelCheck, error) {
	c, err := t.b.CheckProfile(r.GetText())
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	return &pb.TunnelCheck{
		Remotes: c.Remotes, NeedsAuth: c.NeedsAuth, KeyEncrypted: c.KeyEncrypted, Scripts: c.Scripts,
		ScriptSecurity: int32(c.ScriptSecurity), Refused: c.Refused,
	}, nil
}

func (t *toolsServer) ParseLinks(_ context.Context, r *pb.ParseLinksRequest) (*pb.Nodes, error) {
	var n Nodes
	var err error
	if len(r.GetData()) > 0 {
		n, err = t.b.ParseFile(r.GetData(), r.GetPassword())
	} else {
		n, err = t.b.ParseLinks(r.GetText())
	}
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	out := &pb.Nodes{NeedsPassword: n.NeedsPassword, Signed: n.Signed}
	for _, x := range n.Nodes {
		out.Nodes = append(out.Nodes, &pb.Node{Name: x.Name, Protocol: x.Protocol, Options: x.Options, Server: x.Server, Warning: x.Warning, Username: x.Username, Password: x.Password})
	}
	for _, x := range n.Skipped {
		out.Skipped = append(out.Skipped, &pb.Skipped{Label: x.Label, Reason: x.Reason})
	}
	return out, nil
}

func (t *toolsServer) ParseEntries(_ context.Context, r *pb.ParseEntriesRequest) (*pb.Entries, error) {
	e, err := t.b.ParseEntries(r.GetText(), r.GetFormat(), r.GetWantLines())
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	return &pb.Entries{Count: int32(e.Count), Skipped: int32(e.Skipped), Lines: e.Lines}, nil
}

func (t *toolsServer) CheckRules(_ context.Context, r *pb.CheckRulesRequest) (*pb.CheckRulesResponse, error) {
	if r.GetRules() == nil {
		return nil, status.Error(codes.InvalidArgument, "check_rules needs the rules")
	}
	spec, err := ruleSpecFromPB(r.GetRules())
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	if err := t.b.CheckRules(spec); err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	return &pb.CheckRulesResponse{}, nil
}

func (t *toolsServer) CheckRuleSet(_ context.Context, r *pb.CheckRuleSetRequest) (*pb.RuleSetInfo, error) {
	i, err := t.b.CheckRuleSet(r.GetData())
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	return &pb.RuleSetInfo{Data: i.Data, Rules: int32(i.Rules)}, nil
}

func (t *toolsServer) CanonEntries(_ context.Context, r *pb.CanonEntriesRequest) (*pb.CanonEntriesResponse, error) {
	out := &pb.CanonEntriesResponse{}
	for _, c := range t.b.CanonEntries(r.GetLines()) {
		out.Canon = append(out.Canon, &pb.Canon{Line: c.Line, Entry: c.Entry, Error: c.Error})
	}
	return out, nil
}

func (s *supervisorServer) Watch(_ *pb.WatchRequest, st grpc.ServerStreamingServer[pb.WatchEvent]) error {
	w, ok := s.b.(Watcher)
	if !ok {
		return status.Error(codes.Unimplemented, "this service does not push events")
	}
	// Subscribe before reading the status: a change in between is then an event, never a gap.
	events, cancel := w.Subscribe()
	defer cancel()
	first := s.b.Status()
	if err := st.Send(&pb.WatchEvent{Event: &pb.WatchEvent_Status{Status: statusToPB(first)}}); err != nil {
		return err
	}
	hb := time.NewTicker(HeartbeatEvery)
	defer hb.Stop()
	for {
		var out *pb.WatchEvent
		select {
		case <-st.Context().Done():
			return nil
		case e, ok := <-events:
			if !ok {
				return status.Error(codes.Aborted, "the client fell behind: subscribe again")
			}
			switch {
			case e.Status != nil:
				out = &pb.WatchEvent{Event: &pb.WatchEvent_Status{Status: statusToPB(*e.Status)}}
			case e.Speed != nil:
				out = &pb.WatchEvent{Event: &pb.WatchEvent_Speed{Speed: &pb.SpeedSample{TMs: e.Speed.T, Down: e.Speed.Down, Up: e.Speed.Up}}}
			case e.AutoTest != nil:
				out = &pb.WatchEvent{Event: &pb.WatchEvent_AutoTest{AutoTest: &pb.AutoTest{Id: e.AutoTest.ID, AtMs: e.AutoTest.AtMS,
					Result: &pb.TestResult{Ms: int32(e.AutoTest.Result.MS), Error: e.AutoTest.Result.Error, Detail: e.AutoTest.Result.Detail}}}}
			default:
				continue
			}
		case <-hb.C:
			out = &pb.WatchEvent{Event: &pb.WatchEvent_Heartbeat{Heartbeat: &pb.Heartbeat{}}}
		}
		if err := st.Send(out); err != nil {
			return err
		}
	}
}

func (s *supervisorServer) TestStream(r *pb.TestStreamRequest, st grpc.ServerStreamingServer[pb.TestEvent]) error {
	ts, ok := s.b.(TestStreamer)
	if !ok {
		return status.Error(codes.Unimplemented, "this service does not stream tests")
	}
	o := TestOptions{Method: r.GetMethod(), URL: r.GetUrl(), TimeoutMS: int(r.GetTimeoutMs())}
	if err := o.Validate(); err != nil {
		return fail(codes.InvalidArgument, err)
	}
	var mu sync.Mutex // a stream's Send is not safe from several goroutines
	var sendErr error
	ctx, cancel := context.WithCancel(st.Context())
	defer cancel()
	ts.TestStream(ctx, r.GetIds(), o, func(id string, t TestResult) {
		mu.Lock()
		defer mu.Unlock()
		if sendErr != nil {
			return
		}
		if sendErr = st.Send(&pb.TestEvent{Id: id, Result: &pb.TestResult{Ms: int32(t.MS), Error: t.Error, Detail: t.Detail}}); sendErr != nil {
			cancel() // the client is gone: stop the rest
		}
	})
	mu.Lock()
	defer mu.Unlock()
	return sendErr
}
