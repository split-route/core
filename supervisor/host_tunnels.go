package supervisor

// The tunnels the host keeps: which is selected, failed or waiting for a sign-in, and connecting, renaming and forgetting them.

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

func (h *host) setSelected(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.selected == id {
		return
	}
	h.selected = id
	h.scheduleLocked()
}

// markFailed shows a tunnel as failed with msg, outside the wanted set.
func (h *host) markFailed(id, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failLocked(id, msg)
}

// isFailed reports whether a tunnel failed and stays out until the user acts.
func (h *host) isFailed(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	v := h.views[id]
	return v != nil && v.state == api.Failed && !v.waiting // waiting for a hop is not a failure of its own
}

// retry forgets that a tunnel failed, so it may be loaded again: the user asked.
// An empty id forgets every failure.
func (h *host) retry(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if id == "" {
		h.refused = nil
	}
	delete(h.refused, id)
	for vid, v := range h.views {
		if (id == "" || id == vid) && v.state == api.Failed {
			*h.views[vid] = view{state: api.Disconnected}
		}
	}
}

// connect asks for a tunnel: it joins the wanted set and the change is applied
// after the settle time.
func (h *host) connect(id, name string, options json.RawMessage) {
	h.connectProtocol(id, name, "openvpn", options)
}

// connectProtocol asks for a tunnel of any protocol the core runs.
func (h *host) connectProtocol(id, name, protocol string, options json.RawMessage) {
	h.connectSig(id, name, protocol, options, "")
}

// connectSig is connectProtocol for a tunnel Apply built from a fingerprinted source.
func (h *host) connectSig(id, name, protocol string, options json.RawMessage, sig string) {
	h.connectChain(id, name, protocol, options, sig, "", "", false, nil)
}

// connectChain is connectSig for a tunnel that goes through another (via, by ID, and its name for messages).
func (h *host) connectChain(id, name, protocol string, options json.RawMessage, sig, via, viaName string, noServerDNS bool, bypass []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.waiting, id)
	v := h.viewLocked(id)
	*v = view{state: api.Connecting}
	if i := h.wantedIndex(id); i >= 0 {
		w := h.wanted[i]
		w.options, w.name, w.protocol, w.sig, w.via, w.viaName, w.noServerDNS, w.bypass = options, name, protocol, sig, via, viaName, noServerDNS, bypass
	} else {
		h.wanted = append(h.wanted, &wantedTunnel{id: id, name: name, protocol: protocol, options: options, sig: sig, via: via, viaName: viaName, noServerDNS: noServerDNS, bypass: bypass})
	}
	h.scheduleLocked()
}

// loaded reports whether a tunnel is wanted, with the fingerprint and name it was loaded with.
func (h *host) loaded(id string) (sig, name string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i := h.wantedIndex(id); i >= 0 {
		return h.wanted[i].sig, h.wanted[i].name, true
	}
	return "", "", false
}

// known is every tunnel the host holds anything for.
func (h *host) known() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	seen := map[string]bool{}
	for _, w := range h.wanted {
		seen[w.id] = true
	}
	for id := range h.waiting {
		seen[id] = true
	}
	for id := range h.views {
		seen[id] = true
	}
	return slices.Collect(maps.Keys(seen))
}

// tunnelStatuses is every tunnel's state for the API, read from the engine first.
func (h *host) tunnelStatuses() map[string]api.TunnelStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked()
	out := make(map[string]api.TunnelStatus, len(h.views))
	for id, v := range h.views {
		out[id] = api.TunnelStatus{State: v.state, Error: v.err, Need: v.need, LocalIP: v.local, RemoteIP: v.remote, Since: v.since}
	}
	return out
}

// waitForCredentials marks a tunnel as needing credentials from the app.
func (h *host) waitForCredentials(id, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.waiting[id] = name
	*h.viewLocked(id) = view{state: api.NeedsAuth, need: "auth"}
}

func (h *host) isWaiting(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.waiting[id]
	return ok
}

// disconnect stops wanting a tunnel and drops its credentials.
func (h *host) disconnect(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.waiting, id)
	if i := h.wantedIndex(id); i >= 0 {
		h.wanted = slices.Delete(h.wanted, i, i+1)
		h.scheduleLocked()
	}
	*h.viewLocked(id) = view{state: api.Disconnected}
}

// forget drops everything about a tunnel that was removed.
func (h *host) forget(id string) {
	h.disconnect(id)
	h.mu.Lock()
	delete(h.views, id)
	h.mu.Unlock()
}

// rename keeps the name lists use in step with a renamed tunnel.
func (h *host) rename(id, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i := h.wantedIndex(id); i >= 0 {
		h.wanted[i].name = name
		h.scheduleLocked()
	}
}

// setLists replaces the lists the engine applies.
func (h *host) setLists(ls []hostList, ordered bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lists, h.ordered = slices.Clone(ls), ordered
	h.scheduleLocked()
}

// answer gives a running tunnel the credentials it is waiting for (a challenge).
func (h *host) answer(id string, r status.ChallengeResponse) error {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if eng == nil {
		return fmt.Errorf("the tunnel isn't running")
	}
	return eng.AnswerChallenge(id, r)
}
