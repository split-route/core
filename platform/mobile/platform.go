//go:build !windows

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"golang.org/x/sys/unix"
)

// NetworkInterface is one entry of [Platform.Interfaces]'s JSON.
type NetworkInterface struct {
	Index     int32    `json:"index"`
	MTU       int32    `json:"mtu"`
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"` // "address/prefix"
	Flags     uint32   `json:"flags"`     // the kernel's IFF_* bits
	Type      int32    `json:"type"`      // sing-box's interface type: wifi, cellular, ethernet, other
	DNS       []string `json:"dns"`
	Gateway   []string `json:"gateway"`
	Metered   bool     `json:"metered"`
}

// platform adapts [Platform] to sing-box's own platform interface, which is how an engine on Android gets its tunnel (a file
// descriptor from the VpnService), keeps its sockets out of that tunnel, and learns which network is the default. It also is the
// supervisor's Network: the probes' sockets are protected from the VPN the same way. It follows sing-box's libbox adapter.
type platform struct {
	p              Platform
	networkManager adapter.NetworkManager

	access       sync.Mutex
	myTunName    string
	myTunAddress []netip.Addr
	iface        *control.Interface // the default network, nil while there is none
	expensive    bool
	constrained  bool
}

func newPlatform(p Platform) *platform { return &platform{p: p} }

var (
	_ adapter.PlatformInterface   = (*platform)(nil)
	_ tun.DefaultInterfaceMonitor = (*monitor)(nil)
	_ NetworkListener             = (*monitor)(nil)
)

func (w *platform) Initialize(nm adapter.NetworkManager) error { w.networkManager = nm; return nil }

func (w *platform) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (w *platform) AutoDetectInterfaceControl(fd int) error     { return w.p.Protect(int32(fd)) }

func (w *platform) UsePlatformInterface() bool { return true }

func (w *platform) OpenInterface(options *tun.Options, platformOptions option.TunPlatformOptions) (tun.Tun, error) {
	if len(options.IncludeUID) > 0 || len(options.ExcludeUID) > 0 {
		return nil, E.New("platform: unsupported uid options")
	}
	if len(options.IncludeAndroidUser) > 0 {
		return nil, E.New("platform: unsupported android_user option")
	}
	ranges, err := options.BuildAutoRouteRanges(true)
	if err != nil {
		return nil, err
	}
	cfg, err := newTunConfig(options, ranges, platformOptions)
	if err != nil {
		return nil, err
	}
	fd, err := w.p.OpenTun(cfg)
	if err != nil {
		return nil, err
	}
	options.Name, err = tunName(fd)
	if err != nil {
		return nil, E.Cause(err, "query tun name")
	}
	options.InterfaceMonitor.RegisterMyInterface(options.Name)
	// The engine owns its copy; Kotlin keeps the descriptor the VpnService gave it.
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, E.Cause(err, "dup tun file descriptor")
	}
	options.FileDescriptor = dup
	w.access.Lock()
	w.myTunName = options.Name
	w.myTunAddress = w.myTunAddress[:0]
	for _, p := range options.Inet4Address {
		w.myTunAddress = append(w.myTunAddress, p.Addr())
	}
	for _, p := range options.Inet6Address {
		w.myTunAddress = append(w.myTunAddress, p.Addr())
	}
	w.access.Unlock()
	return tun.New(*options)
}

func (w *platform) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }

func (w *platform) MyInterfaceAddress() []netip.Addr {
	w.access.Lock()
	defer w.access.Unlock()
	return append([]netip.Addr(nil), w.myTunAddress...)
}

func (w *platform) UsePlatformDefaultInterfaceMonitor() bool { return true }

func (w *platform) CreateDefaultInterfaceMonitor(l logger.Logger) tun.DefaultInterfaceMonitor {
	return &monitor{platform: w, logger: l}
}

func (w *platform) UsePlatformNetworkInterfaces() bool { return true }

func (w *platform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	raw, err := w.p.Interfaces()
	if err != nil {
		return nil, err
	}
	var list []NetworkInterface
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, E.Cause(err, "interfaces")
	}
	w.access.Lock()
	myTun, def, expensive, constrained := w.myTunName, w.iface, w.expensive, w.constrained
	w.access.Unlock()
	out := make([]adapter.NetworkInterface, 0, len(list))
	for _, n := range list {
		isDefault := n.Name != myTun && def != nil && int(n.Index) == def.Index
		var prefixes []netip.Prefix
		for _, a := range n.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		out = append(out, adapter.NetworkInterface{
			Interface:  control.Interface{Index: int(n.Index), MTU: int(n.MTU), Name: n.Name, Addresses: prefixes, Flags: netFlags(n.Flags)},
			Type:       C.InterfaceType(n.Type),
			DNSServers: n.DNS,
			Gateways: common.Filter(common.Map(n.Gateway, func(s string) netip.Addr {
				a, _ := netip.ParseAddr(s)
				return a.Unmap().WithZone("")
			}), netip.Addr.IsValid),
			Expensive:   n.Metered || isDefault && expensive,
			Constrained: isDefault && constrained,
		})
	}
	return common.UniqBy(out, func(it adapter.NetworkInterface) string { return it.Name }), nil
}

// netFlags is the kernel's IFF_* bits as net.Flags.
func netFlags(raw uint32) net.Flags {
	var f net.Flags
	for bit, flag := range map[uint32]net.Flags{
		syscall.IFF_UP: net.FlagUp, syscall.IFF_RUNNING: net.FlagRunning, syscall.IFF_BROADCAST: net.FlagBroadcast,
		syscall.IFF_LOOPBACK: net.FlagLoopback, syscall.IFF_POINTOPOINT: net.FlagPointToPoint, syscall.IFF_MULTICAST: net.FlagMulticast,
	} {
		if raw&bit != 0 {
			f |= flag
		}
	}
	return f
}

// What this platform does not offer, so sing-box does it itself or leaves it off.
func (w *platform) UnderAppStore() bool                      { return false }
func (w *platform) UnderNetworkExtension() bool              { return false }
func (w *platform) NetworkExtensionIncludeAllNetworks() bool { return false }
func (w *platform) ClearDNSCache()                           {}
func (w *platform) RequestPermissionForWIFIState() error     { return nil }

func (w *platform) UsePlatformWIFIMonitor() bool { return true }

// ReadWIFIState: sing-box asks on every change of network, whether or not a rule needs the answer; reading it counts as a use of the
// phone's location, so without such a rule it is not read.
func (w *platform) ReadWIFIState(context.Context) adapter.WIFIState {
	if w.networkManager == nil || !w.networkManager.NeedWIFIState() {
		return adapter.WIFIState{}
	}
	s, err := w.p.WifiState()
	if err != nil {
		return adapter.WIFIState{}
	}
	bssid, ssid, _ := strings.Cut(s, "\n")
	return adapter.WIFIState{SSID: ssid, BSSID: adapter.NormalizeWIFIBSSID(bssid)}
}

// UsePlatformConnectionOwnerFinder: sing-box always looks for the application behind a connection on Android, and its own way (netlink
// and /proc) is one Android refuses to applications.
func (w *platform) UsePlatformConnectionOwnerFinder() bool { return true }
func (w *platform) FindConnectionOwner(r *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	pkg, err := w.p.ConnectionOwner(r.IpProtocol, r.SourceAddress, r.SourcePort, r.DestinationAddress, r.DestinationPort)
	if err != nil {
		return nil, err
	}
	if pkg == "" {
		return nil, process.ErrNotFound
	}
	return &adapter.ConnectionOwner{UserId: -1, PackageNames: []string{pkg}}, nil
}
func (w *platform) DisableColors() bool                                       { return false }
func (w *platform) UsePlatformNotification() bool                             { return false }
func (w *platform) SendNotification(*adapter.Notification) error              { return nil }
func (w *platform) CancelNotification(string, int32) error                    { return nil }
func (w *platform) UsePlatformNeighborResolver() bool                         { return false }
func (w *platform) StartNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (w *platform) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (w *platform) UsePlatformShell() bool                                    { return false }
func (w *platform) CheckPlatformShell() error                                 { return errors.New("no shell") }
func (w *platform) LookupUser(string) (*adapter.PlatformUser, error) {
	return nil, errors.New("no shell")
}
func (w *platform) LookupSFTPServer() (string, error)     { return "", errors.New("no shell") }
func (w *platform) ReadSystemSSHHostKey() ([]byte, error) { return nil, errors.New("no shell") }
func (w *platform) TailscaleHostname() string             { return "" }
func (w *platform) UsePlatformBridge() bool               { return false }
func (w *platform) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, errors.New("no shell")
}
func (w *platform) UsePlatformAutoRedirect() bool { return false }
func (w *platform) CreateAutoRedirect(adapter.AutoRedirectOptions) (adapter.AutoRedirectSession, error) {
	return nil, errors.New("no auto redirect")
}
func (w *platform) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, errors.New("no bridge")
}

// ── supervisor.Network: probes bypass the VPN by protecting their sockets.

// PhysicalInterface is the default network's index, or 0 while there is none (the probe then runs unbound).
func (w *platform) PhysicalInterface() (int, error) {
	w.access.Lock()
	defer w.access.Unlock()
	if w.iface == nil {
		return 0, nil
	}
	return w.iface.Index, nil
}

// BindControl protects the socket from the VPN: Android has no per-socket interface binding the app may use, and a protected
// socket goes out by the default network. Android refuses that until the person has allowed the app to be a VPN. Unbound (0, the
// VPN is off) there is nothing to bypass, so a refusal is no failure then.
func (w *platform) BindControl(bound int) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var perr error
		if err := c.Control(func(fd uintptr) { perr = w.p.Protect(int32(fd)) }); err != nil {
			return err
		}
		if bound == 0 {
			return nil
		}
		return perr
	}
}

func (w *platform) Ping(context.Context, netip.Addr, int) (time.Duration, error) {
	return 0, errors.New("ping isn't supported on this system")
}

// ── the default network

type monitor struct {
	*platform
	logger      logger.Logger
	callbacks   list.List[tun.DefaultInterfaceUpdateCallback]
	mine        []string
	initialized bool
	dns         []string
}

func (m *monitor) Start() error { return m.p.StartNetworkMonitor(m) }
func (m *monitor) Close() error { return m.p.StopNetworkMonitor() }

func (m *monitor) DefaultInterface() *control.Interface {
	m.access.Lock()
	defer m.access.Unlock()
	return m.iface
}

func (m *monitor) OverrideAndroidVPN() bool { return false }
func (m *monitor) AndroidVPNEnabled() bool  { return false }

func (m *monitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.access.Lock()
	defer m.access.Unlock()
	return m.callbacks.PushBack(cb)
}

func (m *monitor) UnregisterCallback(e *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.access.Lock()
	defer m.access.Unlock()
	m.callbacks.Remove(e)
}

func (m *monitor) RegisterMyInterface(name string) {
	m.access.Lock()
	defer m.access.Unlock()
	m.mine = append(m.mine, name)
}

func (m *monitor) MyInterfaces() []string {
	m.access.Lock()
	defer m.access.Unlock()
	return append([]string(nil), m.mine...)
}

// UpdateDefaultInterface is Kotlin's report of the default network (index -1: none).
func (m *monitor) UpdateDefaultInterface(name string, index int32, expensive, constrained bool) {
	m.access.Lock()
	m.expensive, m.constrained = expensive, constrained
	m.access.Unlock()
	if err := m.networkManager.UpdateInterfaces(); err != nil {
		m.logger.Error(E.Cause(err, "update interfaces"))
	}
	m.access.Lock()
	if index == -1 {
		m.iface, m.dns, m.initialized = nil, nil, true
		cbs := m.callbacks.Array()
		m.access.Unlock()
		for _, cb := range cbs {
			cb(nil, 0)
		}
		return
	}
	old := m.iface
	found, err := m.networkManager.InterfaceFinder().ByIndex(int(index))
	if err != nil {
		m.access.Unlock()
		m.logger.Error(E.Cause(err, "find updated interface: ", name))
		return
	}
	oldDNS := m.dns
	m.iface = found
	m.dns = common.Find(m.networkManager.NetworkInterfaces(), func(it adapter.NetworkInterface) bool { return it.Index == found.Index }).DNSServers
	same := m.initialized && old != nil && old.Name == found.Name && old.Index == found.Index && equalStrings(oldDNS, m.dns)
	m.initialized = true
	cbs := m.callbacks.Array()
	m.access.Unlock()
	if same {
		return
	}
	for _, cb := range cbs {
		cb(found, 0)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
