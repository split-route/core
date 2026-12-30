package files

import (
	"cmp"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"strconv"
	"strings"

	"github.com/split-route/core/config"
)

func marshal(o map[string]any) ([]byte, error) { return json.Marshal(o) }

func joinHostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

// set puts a value that is not empty.
func set(o map[string]any, key, value string) {
	if value != "" {
		o[key] = value
	}
}

// certificatePEM reads a certificate as DER or PEM.
func certificatePEM(data []byte) (string, *x509.Certificate) {
	der := data
	if b, _ := pem.Decode(data); b != nil && b.Type == "CERTIFICATE" {
		der = b.Bytes
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", nil
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})), c
}

// proposals splits a strongSwan proposal list into the ones the engine can offer and the others.
func proposals(s string, ike bool) (known []any, unknown []string) {
	for p := range strings.SplitSeq(s, ",") {
		p = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(p), "!")))
		if p == "" {
			continue
		}
		if err := config.CheckIKEv2Proposal(p, ike); err != nil {
			unknown = append(unknown, p)
		} else {
			known = append(known, p)
		}
	}
	return known, unknown
}

func nonEmpty(s ...string) string { return cmp.Or(s...) }
