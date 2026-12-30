package config

import (
	"encoding/json"
	"testing"
)

func TestCheckIKEv1(t *testing.T) {
	const ike = `{"type":"ikev1-client","server":"vpn.example.com"`
	for name, c := range map[string]struct {
		options string
		ok      bool
	}{
		"key":             {ike + `,"pre_shared_key":"k"}`, true},
		"group":           {ike + `,"pre_shared_key":"k","group":"staff","mode":"aggressive"}`, true},
		"no sign-in":      {ike + `,"pre_shared_key":"k","xauth":false}`, true},
		"no key":          {ike + `}`, false},
		"no server":       {`{"type":"ikev1-client","pre_shared_key":"k"}`, false},
		"mode":            {ike + `,"pre_shared_key":"k","mode":"quick"}`, false},
		"stored user":     {ike + `,"pre_shared_key":"k","username":"u"}`, false},
		"stored password": {ike + `,"pre_shared_key":"k","PassWord":"p"}`, false},
		"reads a file":    {ike + `,"pre_shared_key":"k","certificate_path":"/etc/passwd"}`, false},
		"detour":          {ike + `,"pre_shared_key":"k","detour":"direct"}`, false},
		"weak, off":       {ike + `,"pre_shared_key":"k","ike_proposals":["3des-sha1-modp1024"]}`, false},
		"weak, on":        {ike + `,"pre_shared_key":"k","weak_crypto":true,"ike_proposals":["3des-sha1-modp1024"]}`, true},
		"bad proposal":    {ike + `,"pre_shared_key":"k","esp_proposals":["nonsense"]}`, false},
		"bad certificate": {ike + `,"client_certificate":"x","client_key":"y"}`, false},
	} {
		if err := CheckTunnel("ikev1", []byte(c.options)); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.ok)
		}
	}
	for options, want := range map[string]Endpoint{
		`{"server":"h"}`:                   {Host: "h", Port: 500, UDP: true},
		`{"server":"h","server_port":501}`: {Host: "h", Port: 501, UDP: true},
	} {
		if got, err := TunnelEndpoint("ikev1", json.RawMessage(options)); err != nil || got != want {
			t.Errorf("%s = %+v, %v", options, got, err)
		}
	}
}
