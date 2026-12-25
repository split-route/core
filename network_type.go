package core

import (
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	"github.com/split-route/core/config"
	"github.com/split-route/core/ruleset"
)

// followNetworkType keeps the rule-sets that say which kind of network this is (config.NetworkSet) true while the engine runs. It writes
// them now, as the engine reads them when it is built, and again whenever the default interface changes once watch has its network
// manager.
//
// ponytail: sing-box rereads a rewritten file within a fraction of a second, and a connection opened in between goes by the old kind.
// A change of network ends the open connections anyway.
func followNetworkType(dir string) (watch func(adapter.NetworkManager), err error) {
	var mu sync.Mutex
	write := func(iface string) error {
		mu.Lock()
		defer mu.Unlock()
		kind := ""
		if iface != "" {
			kind = interfaceKind(iface)
		}
		for _, k := range config.NetworkTypes {
			set := ruleset.Nothing
			if k == kind {
				set = ruleset.Everything
			}
			if err := ruleset.WriteFiles(dir, config.NetworkSet(k), map[string][]byte{config.NetworkSet(k) + ".json": set}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := write(outboundInterface()); err != nil {
		return nil, err
	}
	return func(nm adapter.NetworkManager) {
		if nm == nil || nm.InterfaceMonitor() == nil {
			return
		}
		nm.InterfaceMonitor().RegisterCallback(func(iface *control.Interface, _ int) {
			name := ""
			if iface != nil {
				name = iface.Name
			}
			_ = write(name)
		})
	}, nil
}

// outboundInterface is the interface the internet is reached by, asked before the tun is up: the one that has the address a socket to
// the outside gets. Nothing is sent.
func outboundInterface() string {
	c, err := net.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer c.Close()
	own := c.LocalAddr().(*net.UDPAddr).IP
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(own) {
				return i.Name
			}
		}
	}
	return ""
}
