//go:build with_openvpn

package core

import (
	"fmt"
	"net/netip"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/split-route/core/config"
)

// In a running engine the chain skips a member that gives a block-page answer and returns the next one's.
func TestChainDNSInTheEngine(t *testing.T) {
	poisoned, good := fakeDNS(t, "10.10.34.35"), fakeDNS(t, "203.0.113.7")
	cfg := fmt.Sprintf(`{"dns":{"servers":[
		{"type":"udp","tag":"a","server":"127.0.0.1","server_port":%d},
		{"type":"udp","tag":"b","server":"127.0.0.1","server_port":%d},
		{"type":%q,"tag":"chain","servers":["a","b"]}],"final":"chain"},
		"outbounds":[{"type":"direct","tag":"direct"}]}`, poisoned, good, config.ChainDNSType)
	ctx, _ := newContext(config.DNS{})
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(cfg), &opts); err != nil {
		t.Fatal(err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	if got := answerOf(t, service.FromContext[adapter.DNSRouter](ctx), ctx); got != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("answer = %v, want the second member's", got)
	}
}
