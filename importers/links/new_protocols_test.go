package links

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseNaive(t *testing.T) {
	n, err := ParseLink("naive+https://us%40er:p:w@a.example.com?padding=false&extra-headers=X-A%3A%20b%0D%0AX-C%3Ad#My%20server")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(n.Options)
	want := `{"extra_headers":{"X-A":"b","X-C":"d"},"password":"p:w","server":"a.example.com","server_port":443,"tls":{"enabled":true},"type":"naive","username":"us@er"}`
	if string(got) != want || n.Name != "My server" || n.Protocol != "naive" {
		t.Errorf("%s %+v", got, n)
	}
	n, err = ParseLink("naive+quic://u:p@a.example.com:8443")
	if err != nil || n.Options["quic"] != true || n.Options["server_port"] != 8443 || n.Name != "a.example.com" {
		t.Errorf("%+v %v", n, err)
	}
	if _, err := ParseLink("naive+https://u:p@a.example.com?extra-headers=nonsense"); err == nil {
		t.Error("broken headers were taken")
	}
}

func TestParseRealmAndMASQUE(t *testing.T) {
	r, err := Parse([]byte(`{"outbounds":[
		{"type":"hysteria2","tag":"realm","password":"p","tls":{"enabled":true},"realm":{"server_url":"https://r.example.com/x","realm_id":"i","stun_servers":["s"]}}],
		"endpoints":[
		{"type":"masque-client","tag":"mq","on_demand":true,"server":"m.example.com","tls":{"enabled":true}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range r.Nodes {
		got = append(got, n.Name+" "+n.Protocol+" "+n.Server)
	}
	if s := strings.Join(got, "; "); s != "realm hysteria2 r.example.com; mq masque m.example.com:443" {
		t.Error(s)
	}
	if len(r.Skipped) != 0 {
		t.Errorf("skipped = %+v", r.Skipped)
	}
	for _, n := range r.Nodes {
		if n.Options["on_demand"] != nil || n.Options["tag"] != nil {
			t.Errorf("an engine key stayed: %v", n.Options)
		}
	}
}
