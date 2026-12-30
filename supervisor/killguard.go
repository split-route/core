package supervisor

import (
	"log"
	"net/netip"
	"sync"
	"time"
)

// killGuard is the kill switch with a barrier for restarts. A change the engine can't apply live restarts it, and for the moment the old
// tun is gone and the new one not yet up, traffic would leave directly (the kill switch is off unless the person turned it on). So the
// engine asks for a hold just before it stops, which arms the firewall whatever the setting, and releases it once the new engine runs,
// which puts the setting back. A restart that fails never releases: traffic stays blocked until an engine runs again or the VPN is
// turned off. Where the platform can't arm, the hold does nothing (as it never could).
type killGuard struct {
	ks KillSwitch

	mu      sync.Mutex
	on, lan bool // what the last snapshot asked for
	exclude []netip.Prefix
	from    []netip.Addr
	held    bool // a restart is under way, or failed
	update  bool // held since the start, for the VPN the replaced service carried: only for a while (updateHold)
	proxy   bool // the engine runs as a local proxy: no tun, nothing to hold
}

// updateHold is how long a replaced service's block may wait for the VPN to be back. The person may not have the kill switch on, so a
// server that no longer answers, or an app that never comes, must not leave them with no network.
var updateHold = time.Minute

func newKillGuard(ks KillSwitch) *killGuard { return &killGuard{ks: ks} }

// Set is the snapshot's choice. While the barrier is up a request to disarm waits for the release.
func (g *killGuard) Set(on, lan bool, exclude []netip.Prefix, from []netip.Addr) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.on, g.lan, g.exclude, g.from = on, lan, exclude, from
	if g.held && !on {
		return nil
	}
	return g.ks.Set(on, lan, exclude, from)
}

// Restore brings back what was in force. After an update of the service that is a barrier like a restart's: the new engine's start, or
// switching the VPN off, ends it, and time does.
func (g *killGuard) Restore() {
	if !g.ks.Restore() {
		return
	}
	g.mu.Lock()
	g.held, g.update = true, true
	g.mu.Unlock()
	time.AfterFunc(updateHold, func() {
		g.mu.Lock()
		late := g.update
		g.mu.Unlock()
		if late {
			log.Print("the VPN did not come back after the update: traffic is no longer held")
			g.release()
		}
	})
}

func (g *killGuard) Status() (bool, string) { return g.ks.Status() }

// setProxy tells the guard the engine runs as a local proxy, which has no tun to guard: a restart then arms nothing (a failed
// start, a port taken, would leave the firewall blocking a machine with no VPN to blame).
func (g *killGuard) setProxy(on bool) {
	g.mu.Lock()
	g.proxy = on
	g.mu.Unlock()
}

// hold arms the firewall (with the local network allowed, as the engine does) unless it already is.
func (g *killGuard) hold() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held || g.proxy {
		return
	}
	g.held = true
	if g.on {
		return
	}
	if err := g.ks.Set(true, true, g.exclude, g.from); err != nil {
		log.Printf("restart barrier: %v (the restart goes ahead unprotected)", err)
		g.held = false
	}
}

// release ends the barrier and restores what the snapshot asked for.
func (g *killGuard) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.held {
		return
	}
	g.held, g.update = false, false
	if err := g.ks.Set(g.on, g.lan, g.exclude, g.from); err != nil {
		log.Printf("restart barrier: %v", err)
	}
}

// clear drops a barrier a failed restart left, for a VPN that is switched off: the person turned it off, so nothing stays blocked.
func (g *killGuard) clear() {
	g.mu.Lock()
	g.held, g.update = false, false
	g.mu.Unlock()
}

// restartGuarded is an Engine that can ask for the barrier (core's Instance does).
type restartGuarded interface{ SetRestartGuard(hold, release func()) }
