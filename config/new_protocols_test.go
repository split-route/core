package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNewProtocolsRefuseWhatCantRun(t *testing.T) {
	for name, c := range map[string]struct{ protocol, options, want string }{
		"masque":                {"masque", `{"type":"masque-client","server":"a.b","tls":{"enabled":true}}`, ""},
		"masque no tls":         {"masque", `{"type":"masque-client","server":"a.b"}`, "tls must be enabled"},
		"masque on demand":      {"masque", `{"type":"masque-client","server":"a.b","tls":{"enabled":true},"on_demand":false}`, "not allowed"},
		"naive":                 {"naive", `{"type":"naive","server":"a.b","server_port":443,"tls":{"enabled":true,"insecure":false,"server_name":"s"}}`, ""},
		"naive insecure":        {"naive", `{"type":"naive","server":"a.b","server_port":443,"tls":{"enabled":true,"insecure":true}}`, "insecure"},
		"naive folded":          {"naive", `{"type":"naive","server":"a.b","server_port":443,"tls":{"enabled":true,"ALPN":["h2"]}}`, "ALPN"},
		"realm":                 {"hysteria2", `{"type":"hysteria2","password":"p","tls":{"enabled":true},"realm":{"server_url":"https://r.b","realm_id":"i","stun_servers":["s"]}}`, ""},
		"realm and server":      {"hysteria2", `{"type":"hysteria2","server":"a.b","tls":{"enabled":true},"realm":{"server_url":"https://r.b","realm_id":"i","stun_servers":["s"]}}`, "server"},
		"realm named client":    {"hysteria2", `{"type":"hysteria2","tls":{"enabled":true},"realm":{"server_url":"https://r.b","realm_id":"i","stun_servers":["s"],"http_client":"x"}}`, "http_client"},
		"realm reads a file":    {"hysteria2", `{"type":"hysteria2","tls":{"enabled":true},"realm":{"server_url":"https://r.b","realm_id":"i","stun_servers":["s"],"http_client":{"tls":{"certificate_path":"/x"}}}}`, "certificate_path"},
		"ikev2 pq and proposal": {"ikev2", `{"type":"ikev2-client","server":"a.b","post_quantum":"required","ike_proposals":["x"]}`, "ike_proposals"},
	} {
		err := CheckTunnel(c.protocol, []byte(c.options))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// What a server asks over HTTP on the side is looked up the way the server itself is, and nothing comes in through an endpoint.
func TestBuildSetsTheEnginesOwnOptions(t *testing.T) {
	c := baseConfig(t)
	c.Tunnels = []Tunnel{
		{ID: "a", Name: "a", Protocol: "masque", Options: json.RawMessage(`{"type":"masque-client","server":"a.b","tls":{"enabled":true}}`)},
		{ID: "b", Name: "b", Protocol: "hysteria2", Options: json.RawMessage(`{"type":"hysteria2","tls":{"enabled":true},"realm":{"server_url":"https://r.b","realm_id":"i","stun_servers":["s"]}}`)},
	}
	c.Default, c.Lists = "a", nil
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	if mq := cfg["endpoints"].([]any)[0].(map[string]any); mq["system"] != false || mq["on_demand"] != true {
		t.Errorf("masque = %v", mq)
	}
	for _, o := range cfg["outbounds"].([]any) {
		if m := o.(map[string]any); m["type"] == "hysteria2" {
			if client := m["realm"].(map[string]any)["http_client"].(map[string]any); client["domain_resolver"] != bootstrapTag {
				t.Errorf("the realm's client = %v", client)
			}
		}
	}
	first := cfg["route"].(map[string]any)["rules"].([]any)[0].(map[string]any)
	if first["action"] != "reject" || len(first["inbound"].([]any)) != 1 {
		t.Errorf("the first rule = %v", first)
	}
}
