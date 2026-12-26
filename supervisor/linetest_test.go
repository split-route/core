package supervisor

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/split-route/core/speedtest"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

type dialEngine struct {
	*fakeEngine
	ids chan string
}

func (e dialEngine) Dial(_ context.Context, id, _, _ string) (net.Conn, error) {
	select {
	case e.ids <- id:
	default:
	}
	return nil, errors.New("refused")
}

func TestSpeedTestGoesThroughTheDefaultTunnelAndRunsAlone(t *testing.T) {
	e := dialEngine{&fakeEngine{}, make(chan string, 1)}
	a := &Supervisor{host: &host{eng: e, vpnOn: true, selected: "t1", testStop: context.Background()}}
	var first api.SpeedResult
	err := a.speedTest(context.Background(), speedtest.New, func(r api.SpeedResult) {
		first = r
		if err := a.SpeedTest(context.Background(), nil); err == nil {
			t.Error("two at once")
		}
	})
	if err == nil || first.Tunnel != "t1" || first.Direct || <-e.ids != "t1" {
		t.Errorf("%v %+v", err, first)
	}
	a.host.eng = nil
	if err := a.SpeedTest(context.Background(), func(api.SpeedResult) {}); err == nil {
		t.Error("the VPN is on with no engine yet: it must not measure the direct line and call it the VPN's")
	}
}

type countingEngine struct {
	*fakeEngine
	counted []string
}

func (e *countingEngine) Dial(context.Context, string, string, string) (net.Conn, error) {
	c, far := net.Pipe()
	far.Close()
	return c, nil
}

func (e *countingEngine) CountTest(c net.Conn, id, addr string) net.Conn {
	e.counted = append(e.counted, id+" "+addr)
	return c
}

func (e *countingEngine) SpeedTests() []status.Connection {
	return []status.Connection{{ID: "x", App: status.SpeedTests, Host: "speed.example.com", Tunnel: "t1", Down: 5}}
}

func TestSpeedTestIsCountedForItsServer(t *testing.T) {
	e := &countingEngine{fakeEngine: &fakeEngine{}}
	a := &Supervisor{host: &host{eng: e, vpnOn: true, selected: "t1", testStop: context.Background()}}
	_ = a.speedTest(context.Background(), func(d speedtest.Dial) speedtest.Test {
		if c, err := d(context.Background(), "tcp", "speed.example.com:443"); err == nil {
			c.Close()
		}
		return speedtest.Test{Dial: d}
	}, func(api.SpeedResult) {})
	if len(e.counted) == 0 || e.counted[0] != "t1 speed.example.com:443" {
		t.Errorf("counted %v", e.counted)
	}
	l := newUsageLog("")
	now := time.Now()
	l.set(true, now)
	conns := a.host.speedTests()
	conns[0].Started = now
	l.add(now, conns)
	want := api.UsageKey{Slot: usageSlot(now), App: status.SpeedTests, Site: "example.com", Tunnel: "t1"}
	if got, _ := l.from(0); len(got) != 1 || got[0].UsageKey != want || got[0].Down != 5 {
		t.Errorf("%+v", got)
	}
}

func TestParseExitReadsTheNetworksNumber(t *testing.T) {
	for body, want := range map[string]uint32{
		`{"ip":"192.0.2.1","country_code":"FI","connection":{"asn":24940,"org":"x"}}`: 24940,
		`{"ip":"192.0.2.1","asn":"AS24940","org":"x"}`:                                24940,
		`{"ip":"192.0.2.1","asn":24940}`:                                              24940,
		`{"ip":"192.0.2.1","org":"AS24940 Hetzner"}`:                                  24940,
		`{"ip":"192.0.2.1","org":"ASUS"}`:                                             0,
	} {
		if e, err := parseExit([]byte(body)); err != nil || e.ASN != want {
			t.Errorf("%s: %+v %v", body, e, err)
		}
	}
}

// Cloudflare is asked for keys around a server that is WARP itself: they may be the very keys that don't work.
func TestCloudflareIsAskedAroundAWarpServer(t *testing.T) {
	for id, through := range map[string]bool{"t1": true, "warp": false} {
		e := dialEngine{&fakeEngine{}, make(chan string, 1)}
		a := &Supervisor{net: fakeNet{}, host: &host{eng: e, vpnOn: true, selected: id, warpID: "warp"}}
		a.warp = newWarpCheck(a)
		_ = a.askWarp(context.Background(), func(ctx context.Context, c *http.Client) error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://account.invalid/", nil)
			r, err := c.Do(req)
			if err == nil {
				r.Body.Close()
			}
			return err
		})
		select {
		case <-e.ids:
			if !through {
				t.Errorf("%s: asked through WARP", id)
			}
		default:
			if through {
				t.Errorf("%s: asked outside the VPN", id)
			}
		}
	}
}
