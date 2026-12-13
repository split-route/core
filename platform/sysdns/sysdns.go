// Package sysdns points the system's resolver at the engine's tun while the VPN is up, so every lookup the system makes enters the
// tun and is answered by the engine's DNS rules (the pushed resolvers first). It implements supervisor.SystemDNS.
//
// macOS: one SystemConfiguration entry, State:/Network/Service/splitroute/DNS, that matches every name and sorts before the
// interface's own resolvers. Nothing of the interface's settings is touched, so removing the entry restores everything.
// Restore removes it at every start, so a crash (or a kill -9) never leaves the system asking an address nothing answers.
//
// ponytail: tools that read /etc/resolv.conf directly (dig without @) see only configd's primary resolver, which this entry does
// not replace; the engine's DNS hijack still answers what such a tool sends into the tun. Replacing the primary would mean
// rewriting the interface's own entry, which configd rewrites at the next network change.
package sysdns

import (
	"errors"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

// Service is the entry's key under State:/Network/Service/. One fixed key: the tun's name may change between runs.
const Service = "splitroute"

const scutilPath = "/usr/sbin/scutil"

// Runner feeds commands to scutil and returns its combined output.
type Runner func(stdin string) (string, error)

func runScutil(stdin string) (string, error) {
	c := exec.Command(scutilPath)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

// DNS is the system resolver override.
type DNS struct {
	run   Runner
	flush func() // clears the system's DNS cache after a change, so answers from before (fake addresses too) don't outlive it; nil in tests
	on    bool   // darwin only: other systems refuse to set

	mu   sync.Mutex
	addr netip.Addr // what is installed; the zero Addr when nothing is
}

// New is the override of this OS. Other systems get one that refuses to set (the supervisor then keeps the engine's hijack alone).
func New() *DNS { return &DNS{run: runScutil, flush: flushCache, on: runtime.GOOS == "darwin"} }

// NewWithRunner is New with scutil replaced, for tests.
func NewWithRunner(r Runner) *DNS { return &DNS{run: r, on: true} }

var errUnsupported = errors.New("system dns: not supported on this system yet")

// setCommands is the scutil input that installs addr. It is built from a netip.Addr and fixed text only: a newline in anything
// interpolated here would be a command to a root process.
func setCommands(addr netip.Addr) string {
	return "d.init\n" +
		"d.add ServerAddresses * " + addr.String() + "\n" +
		"d.add SupplementalMatchDomains * \"\"\n" + // an empty domain matches every name
		"d.add SupplementalMatchOrders * 0\n" + // before the interface's own resolvers
		"set State:/Network/Service/" + Service + "/DNS\n"
}

const removeCommands = "remove State:/Network/Service/" + Service + "/DNS\n"

// Set makes addr the system's resolver. It is idempotent: the same address again writes nothing.
func (d *DNS) Set(addr netip.Addr) error {
	if !d.on {
		return errUnsupported
	}
	if !addr.IsValid() || addr.Zone() != "" {
		return errors.New("system dns: invalid address")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addr == addr {
		return nil
	}
	if out, err := d.run(setCommands(addr)); err != nil {
		return errors.New("system dns: " + strings.TrimSpace(out) + ": " + err.Error())
	}
	d.addr = addr
	d.flushLocked()
	return nil
}

// Clear removes the entry. It always runs the removal (removing what isn't there is not an error), so it also cleans up an entry
// this process did not make.
func (d *DNS) Clear() {
	if !d.on {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, _ = d.run(removeCommands)
	d.addr = netip.Addr{}
	d.flushLocked()
}

func (d *DNS) flushLocked() {
	if d.flush != nil {
		d.flush()
	}
}

// flushCache clears the macOS resolver caches. Best effort: a failure leaves old answers until they expire.
func flushCache() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

// Restore removes what an earlier run left behind. It runs first at start.
func (d *DNS) Restore() { d.Clear() }

// Installed is the address the system is pointed at, if any.
func (d *DNS) Installed() (netip.Addr, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.addr, d.addr.IsValid()
}

// Off removes the entry from the command line (`splitrouted dns off`).
func Off() error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	out, err := runScutil(removeCommands)
	if err != nil {
		return errors.New("system dns: " + strings.TrimSpace(out) + ": " + err.Error())
	}
	return nil
}

// Servers are the DNS servers set on the network interface named iface (the scoped resolver scutil lists for it), in the order the
// system asks them: the physical interface's own, which the engine can ask itself while the system resolver is pointed at the tun.
// Nil when there are none, or the system can't say (not macOS). It is core.SystemResolvers.
func Servers(iface string) []netip.Addr {
	if runtime.GOOS != "darwin" {
		return nil
	}
	out, err := exec.Command(scutilPath, "--dns").Output()
	if err != nil {
		return nil
	}
	return parseScoped(string(out), iface)
}

// parseScoped reads the "for scoped queries" half of `scutil --dns`: resolvers with their nameservers and `if_index : 12 (en0)`.
// Addresses with a zone (link-local IPv6) are left out: they can't be dialed without one.
func parseScoped(out, iface string) []netip.Addr {
	_, scoped, ok := strings.Cut(out, "for scoped queries")
	if !ok {
		return nil
	}
	var servers []netip.Addr
	var block []netip.Addr
	flush := func(name string) {
		if name == iface {
			servers = append(servers, block...)
		}
		block = nil
	}
	name := ""
	for _, line := range strings.Split(scoped, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "resolver #"):
			flush(name)
			name = ""
		case strings.HasPrefix(line, "nameserver["):
			if _, v, ok := strings.Cut(line, ":"); ok {
				if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && a.Zone() == "" {
					block = append(block, a)
				}
			}
		case strings.HasPrefix(line, "if_index"):
			if i, j := strings.Index(line, "("), strings.LastIndex(line, ")"); i >= 0 && j > i {
				name = line[i+1 : j]
			}
		}
	}
	flush(name)
	return servers
}
