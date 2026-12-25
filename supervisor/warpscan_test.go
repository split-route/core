package supervisor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

const scanKeys = `{"tunnel":"wireguard","private_key":"YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=","peer_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","reserved":[1,2,3],"v4":"172.16.0.2","v6":""}`

func TestWarpScanTriesEveryPlaceAndEndsForTheVPN(t *testing.T) {
	var cfg config.Config
	eng := &fakeEngine{events: make(chan status.Event)}
	h := &host{workDir: filepath.Join(t.TempDir(), "engine"), newEngine: func(c config.Config) (Engine, error) { cfg = c; return eng, nil }}
	a := &Supervisor{host: h}
	eng.tests = map[string]time.Duration{"c3": 40 * time.Millisecond}
	for _, id := range []string{"c0", "c1", "c2"} {
		eng.tests[id] = 0 // an answer of no time at all counts as none
	}
	ctx, cancel := context.WithCancel(context.Background())
	var got []api.WarpPlace
	// The rest never answer: turning the VPN on must not wait for them.
	ended := make(chan error, 1)
	seen := make(chan struct{}, 32)
	go func() {
		ended <- a.WarpScan(ctx, []byte(scanKeys), "", func(p api.WarpPlace) { got = append(got, p); seen <- struct{}{} })
	}()
	for range 4 {
		<-seen
	}
	if err := a.WarpScan(ctx, []byte(scanKeys), "", nil); err == nil {
		t.Error("two at once")
	}
	began := time.Now()
	h.mu.Lock()
	h.endScanLocked()
	h.mu.Unlock()
	if d := time.Since(began); d > time.Second || !eng.closed {
		t.Errorf("the VPN waited %v, closed %v", d, eng.closed)
	}
	if err := <-ended; err == nil {
		t.Error("a search that was cut short looks whole")
	}
	cancel()
	answered := 0
	for _, p := range got {
		if p.Total != len(cfg.Tunnels) || p.Protocol != "wireguard" || p.Server == "" || p.Port == 0 {
			t.Errorf("%+v", p)
		}
		if p.MS > 0 {
			answered++
		}
	}
	if answered != 1 || cfg.Inbound.Mode != "none" || cfg.Validate() != nil {
		t.Errorf("%d answered, inbound %+v, %v", answered, cfg.Inbound, cfg.Validate())
	}
	h.vpnOn = true
	if err := a.WarpScan(context.Background(), []byte(scanKeys), "", nil); err == nil {
		t.Error("beside the VPN")
	}
	if err := a.WarpScan(context.Background(), nil, "", nil); err == nil {
		t.Error("with no account")
	}
}
