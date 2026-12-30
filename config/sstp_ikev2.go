package config

import (
	"errors"
	"fmt"
	"regexp"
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
	// The engine refuses to start with a proposal it can't read, and every tunnel would go down with it.
	for _, key := range []string{"ike_proposals", "esp_proposals"} {
		v, _ := getFold(o, key)
		for _, p := range stringList(v) {
			if err := CheckIKEv2Proposal(p, key == "ike_proposals"); err != nil {
				return fmt.Errorf("%s: %q: %w", key, p, err)
			}
		}
	}
	return nil
}

// stringList is an option that is one string or a list of them.
func stringList(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// The words of an IKEv2 proposal (sing-ikev2's proposal_parse.go).
var (
	ikev2Cipher    = regexp.MustCompile(`^aes(128|192|256)?$`)
	ikev2AEAD      = regexp.MustCompile(`^(aes(128|192|256)gcm(16|128)?|chacha20poly1305)$`)
	ikev2Integrity = regexp.MustCompile(`^sha(1|(2_)?(256|384|512))?$`)
	ikev2PRF       = regexp.MustCompile(`^prfsha(1|256|384|512)$`)
	ikev2Group     = regexp.MustCompile(`^(modp(1024|2048|3072|4096)|ecp(256|384|521)|curve25519|x25519)$`)
	ikev2Extra     = regexp.MustCompile(`^ke[1-7]_(mlkem(768|1024)|modp(1024|2048|3072|4096)|ecp(256|384|521)|curve25519|x25519)$`)
)

// CheckIKEv2Proposal says why the engine can't offer a proposal ("aes256-sha256-modp2048"), or nil.
func CheckIKEv2Proposal(p string, ike bool) error {
	var cipher, aead, integrity, prf, group bool
	for w := range strings.SplitSeq(strings.ToLower(strings.TrimSpace(p)), "-") {
		switch {
		case ikev2Cipher.MatchString(w):
			cipher = true
		case ikev2AEAD.MatchString(w):
			aead = true
		case ikev2Integrity.MatchString(w):
			integrity = true
		case ikev2PRF.MatchString(w):
			prf = true
		case ikev2Group.MatchString(w):
			group = true
		case !ike && (w == "none" || w == "modpnone" || w == "noesn"), ikev2Extra.MatchString(w):
		default:
			return fmt.Errorf("the algorithm %q isn't supported", w)
		}
	}
	switch {
	case !cipher && !aead:
		return errors.New("it has no encryption")
	case cipher && aead:
		return errors.New("it mixes two kinds of encryption (GCM or ChaCha20 with CBC)")
	case cipher && !integrity:
		return errors.New("it has no integrity algorithm")
	case ike && aead && !prf:
		return errors.New("it has no PRF (prfsha256)")
	case ike && !group:
		return errors.New("it has no key exchange group")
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
