package config

import (
	"encoding/json"
	"fmt"
)

// WarpTag is Cloudflare WARP's endpoint (Config.Warp). A tunnel ID has no "/", so no tunnel's tag can be it.
const WarpTag = "warp/out"

// singbox-workaround: endpoint-detour (see CLAUDE.md)
//
// warpHopTag is what the servers go through when WARP comes before them: an outbound with WARP as its one member. Not WARP itself: sing-box
// holds its lock on the endpoints while it starts them, and a WireGuard server looks its hop up right then, so a hop that is an
// endpoint would never be found and the engine would hang.
const warpHopTag = "warp/hop"

// singbox-workaround: fragment-wait (see CLAUDE.md)
//
// PlainType is the outbound type, registered by the engine, that WARP connects through when its handshake is split in TCP pieces.
const PlainType = "splitroute-plain"

const plainTag = "warp/net"

// Warp is a Cloudflare WARP connection beside the tunnels. After: everything the default tunnel would carry enters WARP, which itself
// goes through the default tunnel, so sites see Cloudflare's address and the server sees only WARP. A list or a final route that names
// a tunnel goes out through that tunnel, without WARP, and so do the tests of a single tunnel. Otherwise (before): every tunnel reaches
// its server through WARP, and the network in between sees only WARP.
type Warp struct {
	After    bool            `json:"after,omitempty"`
	Protocol string          `json:"protocol"` // masque or wireguard
	Options  json.RawMessage `json:"options"`  // sing-box's, checked like a tunnel's; the server is an address, so finding it needs no DNS
}

func (w Warp) tunnel() Tunnel {
	return Tunnel{ID: "warp", Name: "WARP", Protocol: w.Protocol, Options: w.Options}
}

func (w *Warp) validate() error {
	if w == nil {
		return nil
	}
	if w.Protocol != "masque" && w.Protocol != "wireguard" {
		return fmt.Errorf("warp: protocol %q is not masque or wireguard", w.Protocol)
	}
	if err := w.tunnel().validate(); err != nil {
		return fmt.Errorf("warp: %w", err)
	}
	return nil
}

// endpoint is WARP's own endpoint in the built config.
func (w Warp) endpoint(c Config) (map[string]any, error) {
	t := w.tunnel()
	o, err := t.options(protocols[t.Protocol])
	if err != nil {
		return nil, fmt.Errorf("warp: %w", err)
	}
	o["tag"], o["system"] = WarpTag, false
	engineOptions(t, o, bootstrapTag)
	if w.After {
		o["detour"] = SelectorTag
		return o, nil
	}
	o["domain_resolver"] = bootstrapTag
	splitMASQUE(c, o) // WARP is what the network sees now
	return o, nil
}

// splitMASQUE splits the TLS handshake of a MASQUE connection the network sees, as the settings ask; whoever calls it adds plainTag's
// outbound when o goes through it. HTTP/3 has no TCP to split.
func splitMASQUE(c Config, o map[string]any) {
	tls, ok := o["tls"].(map[string]any)
	if v, _ := o["version"].(float64); v != 2 || !ok {
		return
	}
	if c.TLSFragment {
		tls["fragment"], o["detour"] = true, plainTag
	} else if c.TLSRecordFragment {
		tls["record_fragment"] = true
	}
}
