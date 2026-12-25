package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// IKEv2Transports are the ways sing-box's IKEv2 client reaches a server: UDP port 500 (moving to 4500 behind a NAT), UDP 4500 from the
// start, and TCP. None needs a raw socket: ESP always travels inside UDP or TCP.
var IKEv2Transports = []string{"udp", "udp_encapsulation", "tcp"}

// checkSSTP refuses SSTP options that can't run: the protocol is PPP inside HTTPS, so there is no SSTP without TLS.
func checkSSTP(o map[string]any) error {
	if err := checkServer(o); err != nil {
		return err
	}
	v, _ := getFold(o, "tls")
	tls, _ := v.(map[string]any)
	if on, _ := getFold(tls, "enabled"); on != true {
		return errors.New("SSTP runs inside TLS: tls must be enabled")
	}
	return nil
}

// checkIKEv2 refuses IKEv2 options that can't run.
func checkIKEv2(o map[string]any) error {
	if err := checkServer(o); err != nil {
		return err
	}
	if v, set := getFold(o, "transport"); set && v != "" {
		t, _ := v.(string)
		if !slices.Contains(IKEv2Transports, t) {
			return fmt.Errorf("transport must be one of %s", strings.Join(IKEv2Transports, ", "))
		}
	}
	if pq, _ := getFold(o, "post_quantum"); pq != nil && pq != "" {
		if _, set := getFold(o, "ike_proposals"); set {
			return errors.New("post_quantum chooses the IKE proposals itself: ike_proposals can't be set with it")
		}
	}
	return nil
}

// IKEv2SignsInWithoutUser is whether the options hold a sign-in of their own (a pre-shared key or a client certificate), so that no user
// name is needed.
func IKEv2SignsInWithoutUser(o map[string]any) bool {
	for _, k := range []string{"pre_shared_key", "client_certificate", "eap_tls"} {
		if v, _ := getFold(o, k); v != nil && v != "" {
			return true
		}
	}
	return false
}

// checkServer checks server and server_port (which may be left out: each protocol has its own).
func checkServer(o map[string]any) error {
	v, _ := getFold(o, "server")
	if s, _ := v.(string); strings.TrimSpace(s) == "" {
		return errors.New("the server's address is missing")
	}
	if p, set := getFold(o, "server_port"); set {
		if _, ok := portNumber(p); !ok {
			return errors.New("the server's port isn't valid")
		}
	}
	return nil
}
