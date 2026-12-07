package api

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

// MaxMessage bounds one message either way: a snapshot carries every list's entries (release lists run to a few MB of text
// each) and imported rule-sets. grpc-go's default is 4 MB, which a real snapshot can pass. The app's client must set the same.
const MaxMessage = 64 << 20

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
	return &pb.LogsResponse{Lines: s.b.Logs()}, nil
}

func (s *supervisorServer) RouteTest(_ context.Context, r *pb.RouteTestRequest) (*pb.RouteResult, error) {
	rr, err := s.b.RouteTest(r.GetQuery())
	if err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.RouteResult{Kind: rr.Kind, List: rr.List, Action: string(rr.Action), Tunnel: rr.Tunnel, Notes: rr.Notes}, nil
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
	return &pb.ExitIpResponse{Ip: e.IP, Country: e.Country}, nil
}

func (s *supervisorServer) Restart(context.Context, *pb.RestartRequest) (*pb.RestartResponse, error) {
	if err := s.b.Restart(); err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return &pb.RestartResponse{}, nil
}

func (s *supervisorServer) LegacyExport(context.Context, *pb.LegacyExportRequest) (*pb.LegacyState, error) {
	l, err := s.b.LegacyExport()
	if err != nil {
		return nil, fail(codes.FailedPrecondition, err)
	}
	return legacyToPB(l), nil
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
	n, err := t.b.ParseLinks(r.GetText())
	if err != nil {
		return nil, fail(codes.InvalidArgument, err)
	}
	out := &pb.Nodes{}
	for _, x := range n.Nodes {
		out.Nodes = append(out.Nodes, &pb.Node{Name: x.Name, Protocol: x.Protocol, Options: x.Options, Server: x.Server, Warning: x.Warning})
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
