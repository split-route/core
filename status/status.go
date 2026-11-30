// Package status holds the data a running instance reports: tunnel states, challenges, events and traffic
// counters. It is plain data with no sing-box dependency, so the wire types and apps can use it cheaply.
package status

import "time"

// State is a tunnel's state.
type State string

const (
	StateStopped    State = "stopped"
	StateConnecting State = "connecting"
	StateConnected  State = "connected"
	StateNeedsAuth  State = "needs_auth" // a challenge is waiting for AnswerChallenge
	StateFailed     State = "failed"     // stopped for the reason in Error; Reload or Stop and Start to retry
	StateReady      State = "ready"      // protocols with no session of their own: usable once the instance runs
)

// TunnelInfo is what a connected tunnel reports about itself.
type TunnelInfo struct {
	Server  string    `json:"server,omitempty"`
	Network string    `json:"network,omitempty"`
	Cipher  string    `json:"cipher,omitempty"`
	IPv4    []string  `json:"ipv4,omitempty"`
	IPv6    []string  `json:"ipv6,omitempty"`
	DNS     []string  `json:"dns,omitempty"`
	MTU     int       `json:"mtu,omitempty"`
	Since   time.Time `json:"since,omitzero"`
}

// Challenge is a question a tunnel asks the user: credentials, a one-time
// code, or a message to show.
type Challenge struct {
	ID            string    `json:"id"`
	Kind          string    `json:"kind"`
	Username      string    `json:"username,omitempty"`
	Message       string    `json:"message,omitempty"`
	URL           string    `json:"url,omitempty"`
	SecretMessage string    `json:"secret_message,omitempty"`
	Echo          bool      `json:"echo,omitempty"`
	PreviousError string    `json:"previous_error,omitempty"`
	Deadline      time.Time `json:"deadline,omitzero"`
	// Fields are the inputs of a form challenge (OpenConnect); empty for a plain sign-in.
	Fields []ChallengeField `json:"fields,omitempty"`
}

// ChallengeField is one input of a form challenge. Kind is "text", "password" or "select".
type ChallengeField struct {
	Key     string   `json:"key"`
	Label   string   `json:"label,omitempty"`
	Kind    string   `json:"kind"`
	Value   string   `json:"value,omitempty"`
	Options []string `json:"options,omitempty"`
}

// ChallengeResponse answers a Challenge.
type ChallengeResponse struct {
	Username string
	Password string
	Secret   string
}

// TunnelStatus is one tunnel's state.
type TunnelStatus struct {
	ID        string      `json:"id"`
	State     State       `json:"state"`
	Error     string      `json:"error,omitempty"`
	Info      *TunnelInfo `json:"info,omitempty"`
	Challenge *Challenge  `json:"challenge,omitempty"`
	// CancelChallenge is a pending challenge the instance gives up on, once (a browser sign-in it can't do, a form the server
	// asked again after a refusal): the endpoint stops waiting on it. Not part of the status the apps see.
	CancelChallenge string `json:"-"`
}

// Status is the instance's state; it is the truth, events only say it changed.
type Status struct {
	Running bool `json:"running"`
	// Default is the ID of the tunnel that carries traffic no list names.
	Default string         `json:"default"`
	Tunnels []TunnelStatus `json:"tunnels"`
}

// EventKind says what an Event carries.
type EventKind string

const (
	EventTunnel EventKind = "tunnel" // a tunnel's state changed
	EventLog    EventKind = "log"    // a log line
)

// Event is something the instance tells the app. Delivery is best effort: a slow
// consumer loses events (Status is always right).
type Event struct {
	Time    time.Time     `json:"time"`
	Kind    EventKind     `json:"kind"`
	Tunnel  *TunnelStatus `json:"tunnel,omitempty"`
	Level   string        `json:"level,omitempty"`
	Message string        `json:"message,omitempty"`
}

// Stats is what the instance has carried since it started: bytes in each direction, split into traffic that went straight out
// and traffic a server carried, and the fastest second seen since the last call. Nothing about where the traffic went is kept.
type Stats struct {
	// Since is when this instance started; the counters begin at zero then.
	Since time.Time
	// Download is from the network to the apps, upload the other way.
	DirectDown, DirectUp, ProxyDown, ProxyUp int64
	// PeakDown and PeakUp are the most bytes in one second since the last call (which reset them), over both classes.
	PeakDown, PeakUp int64
}
