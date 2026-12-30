// Package killswitch blocks traffic that would leave outside the tunnel; it implements supervisor.KillSwitch.
//
// macOS (PF): while the VPN is on (or always, if so set), a pf anchor blocks every outbound packet that
// isn't the engine's own (root's sockets: tunnel servers and direct lists), the
// tun, loopback or, if asked, the local network. The rules live in the kernel, so
// they outlive the engine, this service and the app: a dropped tunnel blocks
// traffic instead of leaking it. They go away only when Apply is told to turn
// them off (the VPN switch or the kill switch) or by `splitroute killswitch off`.
// pf starts empty at boot, so the service keeps one marker file while the rules
// should be in force and loads them again at start, before the app sends anything.
//
// ponytail: root-owned sockets pass, so any root process (sudo curl) bypasses it;
// pf matches users, not programs. A Network Extension (includeAllNetworks) replaces
// this file.
package killswitch

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	pfctlPath = "/sbin/pfctl"
	// markerName is the file in the state directory that exists while the rules should be loaded:
	// "lan", "nolan" or, for the replacement of the service alone (HoldForUpdate), "update". It is the one thing the service keeps on disk (root, 0600).
	markerName = "killswitch"

	markLAN, markNoLAN, markUpdate = "lan", "nolan", "update"
)

func runPF(args []string, stdin string) (string, error) {
	c := exec.Command(pfctlPath, args...)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

// tunNet is the engine's tun subnet, hardcoded in core/build.go (the tun inbound's "address").
// Keep the two in step. ponytail: matching the source address instead of the interface, because
// Apple's pf does not match `on utun` (the group name) against utunN: every packet into the tun
// was dropped. A process that pins itself to another interface with this source could leak;
// root already bypasses the rules, so that is accepted.
const tunNet = "172.19.0.0/30"

// rules is the anchor's ruleset. It is fixed text: nothing from the
// socket reaches it but the LAN flag and the networks the tun leaves out (parsed prefixes, never text): those are meant to go out
// directly, and an application's socket to them would otherwise be blocked. The pass rules for lo0 and the tun are stateless:
// a `flags S/SA keep state` rule only matches a SYN, so a flow that began before the
// rules loaded (or whose state was dropped) would fall through to the block.
//
// from are this machine's addresses in other VPNs. They are matched like the tun's, by source address and for the same reason. What
// leaves from one goes into that VPN's interface; that VPN's own packets to its servers are root's sockets.
func rules(lan bool, exclude []netip.Prefix, from []netip.Addr) string {
	r := []string{
		"pass quick on lo0 all no state",
		"pass out quick inet from " + tunNet + " to any no state",
		"pass out quick proto { tcp, udp } from any to any user 0",
		"pass out quick inet6 proto icmp6 from any to any icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
	}
	if lan {
		r = append(r,
			"pass out quick inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 }",
			"pass out quick inet6 from any to { fe80::/10, fc00::/7, ff00::/8 }")
	}
	for _, p := range exclude {
		family := "inet"
		if p.Addr().Is6() {
			family = "inet6"
		}
		r = append(r, "pass out quick "+family+" from any to "+p.String())
	}
	for _, a := range from {
		r = append(r, "pass out quick inet from "+a.String()+" to any no state")
	}
	return strings.Join(append(r, "block drop out quick all"), "\n") + "\n"
}

// onNetwork is whether an address is this machine's on a network rather than in a VPN, whose interface is point to point. Letting traffic
// leave from such an address would take the kill switch apart. An address no interface has yet is fine: that VPN is off. Tests replace it.
var onNetwork = func(a netip.Addr) bool {
	ifs, err := net.Interfaces()
	if err != nil {
		return true // when in doubt, block
	}
	for _, i := range ifs {
		if i.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return true
		}
		for _, x := range addrs {
			if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
				return true
			}
		}
	}
	return false
}

var pfToken = regexp.MustCompile(`Token\s*:\s*(\d+)`)

// PF is the macOS kill switch: it owns the pf anchor. The supervisor's Apply is its only caller, under its apply lock.
type PF struct {
	anchor string // Apple's pf.conf evaluates only anchors under com.apple/
	run    func(args []string, stdin string) (string, error)
	marker string // path of the marker file

	mu     sync.Mutex
	token  string // our pf enable reference; released on disarm, never `pfctl -d`
	armed  bool
	synced bool // the anchor's state was set by this run: a restarted service doesn't know what the last one left
	err    string
}

// Anchor is the pf anchor of a service: Apple's pf.conf evaluates only anchors under com.apple/. Two services with different
// names never touch each other's rules.
func Anchor(name string) string { return "com.apple/250." + name }

// NewPF keeps its marker file in stateDir and its rules in anchor.
func NewPF(stateDir, anchor string) *PF {
	return &PF{anchor: anchor, run: runPF, marker: filepath.Join(stateDir, markerName)}
}

// Set makes the anchor match the snapshot. Arming reloads the rules every time
// (cheap, and it undoes a flush by another tool or `killswitch off`).
func (k *PF) Set(on, lan bool, exclude []netip.Prefix, from []netip.Addr) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var err error
	switch {
	case on:
		mark := markNoLAN
		if lan {
			mark = markLAN
		}
		err = k.arm(mark, exclude, from)
	case k.armed || !k.synced:
		err = k.disarm()
	}
	k.err = ""
	if err != nil {
		k.err = err.Error()
	}
	return err
}

// writeMarker is atomic, so a crash leaves the old marker or the new one, never half of one.
func (k *PF) writeMarker(mark string) error {
	if err := os.MkdirAll(filepath.Dir(k.marker), 0o755); err != nil {
		return err
	}
	tmp := k.marker + ".tmp"
	if err := os.WriteFile(tmp, []byte(mark+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.marker)
}

// Restore loads the rules again if a marker says the last run left them in force: pf is empty
// after a reboot, and the network must not be open until the app sends its snapshot. An
// unreadable marker arms too (without the LAN): when in doubt, block. The networks the tun leaves out are not recorded: they are
// blocked too until the snapshot names them again, and so is what leaves from other VPNs' addresses. True: only the replacement of the service left them.
func (k *PF) Restore() bool {
	b, err := os.ReadFile(k.marker)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	mark := strings.TrimSpace(string(b))
	if err != nil || mark != markLAN && mark != markUpdate {
		mark = markNoLAN
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.arm(mark, nil, nil); err != nil {
		k.err = err.Error()
		log.Printf("%v", err)
		return false
	}
	log.Print("kill switch: rules restored from the marker")
	return mark == markUpdate
}

// tunUp is whether the engine's tun is there: the VPN carries this machine's traffic now. Tests replace it.
var tunUp = func() bool {
	addrs, _ := net.InterfaceAddrs()
	tun := netip.MustParsePrefix(tunNet)
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Masked() == tun {
			return true
		}
	}
	return false
}

// HoldForUpdate blocks what would leave outside the tunnel while the service is replaced, whatever the setting: the rules go up while
// the old engine still runs, and the new service lifts them once its own does (see Restore). It does nothing with the VPN off, or when the kill
// switch has its rules in force already. lift takes them down again, for a new service that does not come up; it is never nil.
func (k *PF) HoldForUpdate() (lift func() error, err error) {
	none := func() error { return nil }
	if _, err := os.Stat(k.marker); !errors.Is(err, fs.ErrNotExist) || !tunUp() {
		return none, nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.arm(markUpdate, nil, nil); err != nil {
		_ = k.disarm() // half armed is no protection, and nobody would lift it
		return none, err
	}
	return func() error { return k.Set(false, false, nil, nil) }, nil
}

func (k *PF) arm(mark string, exclude []netip.Prefix, from []netip.Addr) error {
	// Left out, not refused: joining a network that gives this machine that address must not stop the VPN.
	from = slices.DeleteFunc(slices.Clone(from), func(a netip.Addr) bool {
		bad := onNetwork(a)
		if bad {
			log.Print("kill switch: an address given for another VPN is this machine's on its network: not let through")
		}
		return bad
	})
	// The marker first: rules without one would not survive a reboot, so refuse to start unprotected.
	if err := k.writeMarker(mark); err != nil {
		return fmt.Errorf("kill switch: write marker: %w", err)
	}
	if k.token == "" {
		out, err := k.run([]string{"-E"}, "")
		if err != nil {
			return fmt.Errorf("kill switch: enable pf: %w: %s", err, strings.TrimSpace(out))
		}
		if m := pfToken.FindStringSubmatch(out); m != nil {
			k.token = m[1]
		}
	}
	if out, err := k.run([]string{"-a", k.anchor, "-f", "-"}, rules(mark != markNoLAN, exclude, from)); err != nil {
		return fmt.Errorf("kill switch: load rules: %w: %s", err, strings.TrimSpace(out))
	}
	k.armed, k.synced = true, true
	return nil
}

func (k *PF) disarm() error {
	if out, err := k.run([]string{"-a", k.anchor, "-F", "all"}, ""); err != nil {
		return fmt.Errorf("kill switch: flush rules: %w: %s", err, strings.TrimSpace(out))
	}
	if err := os.Remove(k.marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("kill switch: remove marker: %w", err) // the rules are gone but a reboot would load them: report it
	}
	k.armed, k.synced = false, true
	if k.token != "" {
		_, _ = k.run([]string{"-X", k.token}, "")
		k.token = ""
	}
	return nil
}

func (k *PF) Status() (armed bool, err string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.armed, k.err
}

// Off is `splitroute killswitch off`: the way out when the app can't be reached. The app re-arms on its next snapshot
// unless its setting is off too.
func Off(stateDir, anchor string) error {
	out, err := runPF([]string{"-a", anchor, "-F", "all"}, "")
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	if err := os.Remove(filepath.Join(stateDir, markerName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
