package warp

import "encoding/json"

// Candidate is one place WARP may answer at, as Settings name it.
type Candidate struct {
	Protocol, Server string
	Port             int
}

// The addresses that answered each protocol from one unfiltered network in December 2026 (Cloudflare publishes only the networks they are
// in), and the ports it names.
// Networks that block WARP usually block some of the addresses, or some of the ports.
var (
	places = map[string][]string{
		"h2":      {masqueIP, "162.159.198.3"},
		"h3":      {masqueIP, "162.159.198.1"},
		WireGuard: {wgIP, "162.159.195.5", "188.114.96.5", "188.114.97.5", "188.114.98.5", "188.114.99.5"},
	}
	wgPorts     = []int{2408, 500, 1701, 4500}
	masquePorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}
)

// Candidates are the places to try for the tunnel the keys are for, the usual ones first; none for keys that can't be read.
func Candidates(keys []byte) []Candidate {
	var k Keys
	if json.Unmarshal(keys, &k) != nil {
		return nil
	}
	ports := masquePorts
	if k.Tunnel == WireGuard {
		ports = wgPorts
	}
	var out []Candidate
	for _, port := range ports {
		for _, p := range k.protocols() {
			for _, s := range places[p] {
				out = append(out, Candidate{Protocol: p, Server: s, Port: port})
			}
		}
	}
	return out
}
