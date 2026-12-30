package files

import (
	"bytes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // how Cisco's client hides a password in its file
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/split-route/core/importers/links"
)

// ---- strongSwan (.sswan)

type sswan struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Remote struct {
		Addr string `json:"addr"`
		Port int    `json:"port"`
		ID   string `json:"id"`
		Cert string `json:"cert"`
	} `json:"remote"`
	Local struct {
		EAPID string `json:"eap_id"`
		ID    string `json:"id"`
		P12   string `json:"p12"`
	} `json:"local"`
	IKE string `json:"ike-proposal"`
	ESP string `json:"esp-proposal"`
	MTU int    `json:"mtu"`
}

func isSSwan(text string) bool {
	if !strings.HasPrefix(strings.TrimSpace(text), "{") {
		return false
	}
	var p struct {
		Type   string         `json:"type"`
		Remote map[string]any `json:"remote"`
	}
	return json.Unmarshal([]byte(text), &p) == nil && strings.HasPrefix(p.Type, "ikev2-") && p.Remote != nil
}

// parseSSwan reads a profile of strongSwan's Android app.
func parseSSwan(text, password string) (links.Result, error) {
	var res links.Result
	var p sswan
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		return res, errors.New("the strongSwan profile isn't valid")
	}
	name := nonEmpty(p.Name, p.Remote.Addr, "VPN")
	o := map[string]any{"type": "ikev2-client", "server": p.Remote.Addr}
	n := links.Node{Name: name, Protocol: "ikev2", Options: o}
	if p.Remote.Port != 0 { // with a port of its own the app never moves to 4500: it speaks the encapsulated form from the start
		o["server_port"], o["transport"] = p.Remote.Port, "udp_encapsulation"
	}
	set(o, "remote_id", p.Remote.ID)
	set(o, "local_id", p.Local.ID)
	var ca string
	if p.Remote.Cert != "" {
		raw, err := decodeBase64(p.Remote.Cert)
		if err == nil {
			ca, _ = certificatePEM(raw)
		}
		if ca == "" {
			return res, errors.New("the server's certificate in the strongSwan profile isn't valid")
		}
		o["certificate"] = ca
	}
	switch p.Type {
	case "ikev2-eap":
		n.Username = p.Local.EAPID
	case "ikev2-cert", "ikev2-eap-tls":
		if p.Local.P12 == "" {
			skip(&res, name, "the certificate it signs in with isn't in the file")
			return res, nil
		}
		raw, err := decodeBase64(p.Local.P12)
		if err != nil {
			return res, errPKCS12
		}
		id, err := readIdentity(raw, password)
		if err != nil {
			return res, err
		}
		if p.Type == "ikev2-cert" {
			o["client_certificate"], o["client_key"] = id.cert, id.key
			break
		}
		e := map[string]any{"client_certificate": id.cert, "client_key": id.key}
		set(e, "identity", p.Local.EAPID)
		set(e, "certificate", ca)
		o["eap_tls"] = e
	default:
		skip(&res, name, "the sign-in method %q isn't supported", p.Type)
		return res, nil
	}
	for key, s := range map[string]string{"ike_proposals": p.IKE, "esp_proposals": p.ESP} {
		known, unknown := proposals(s, key == "ike_proposals")
		if len(known) == 0 && len(unknown) > 0 {
			skip(&res, name, "its encryption (%s) isn't supported", strings.Join(unknown, ", "))
			return res, nil
		}
		if len(known) > 0 {
			o[key] = known
		}
	}
	if p.MTU >= 1280 && p.MTU <= 1400 {
		o["mtu"] = p.MTU
	}
	add(&res, n)
	return res, nil
}

// ---- Cisco VPN Client (.pcf)

func parsePCF(text string) (links.Result, error) {
	var res links.Result
	for _, s := range readINI(text) {
		if !strings.EqualFold(s.name, "main") {
			continue
		}
		k := s.keys
		host := bareHost(k["host"])
		name := nonEmpty(k["description"], host, "VPN")
		if t := k["authtype"]; t != "" && t != "1" {
			skip(&res, name, "only a group password is supported: its certificate isn't in the file")
			continue
		}
		if k["enablenat"] != "0" && k["tunnelingmode"] == "1" {
			skip(&res, name, "IPsec over TCP isn't supported")
			continue
		}
		key, err := ciscoSecret(k["grouppwd"], k["enc_grouppwd"])
		if err != nil {
			skip(&res, name, "%s", err)
			continue
		}
		if key == "" {
			skip(&res, name, "the group's password isn't in the file")
			continue
		}
		o := map[string]any{"type": "ikev1-client", "server": host, "pre_shared_key": key}
		set(o, "group", k["groupname"])
		n := links.Node{Name: name, Protocol: "ikev1", Options: o, Username: k["username"]}
		if n.Password, err = ciscoSecret(k["userpassword"], k["enc_userpassword"]); err != nil {
			n.Password = ""
		}
		if g := k["dhgroup"]; g == "1" || g == "2" || g == "" { // the client's own default is group 2
			n.Warning = weakWarning
		}
		add(&res, n)
	}
	if len(res.Nodes)+len(res.Skipped) == 0 {
		return res, errors.New("the Cisco profile has no server in it")
	}
	return res, nil
}

const weakWarning = "Made for an old Cisco server. If it does not connect, allow weak encryption in its settings."

// ciscoSecret is a password of a .pcf: as it is, or hidden with a key that is in the file itself (which protects nothing).
func ciscoSecret(plain, hidden string) (string, error) {
	if plain != "" || hidden == "" {
		return plain, nil
	}
	bad := errors.New("the password in the file is damaged")
	b, err := hex.DecodeString(hidden)
	if err != nil || len(b) < 48 || (len(b)-40)%des.BlockSize != 0 {
		return "", bad
	}
	seed, sum, data := bytes.Clone(b[:20]), b[20:40], b[40:]
	if s := sha1.Sum(data); !bytes.Equal(s[:], sum) {
		return "", bad
	}
	iv := bytes.Clone(seed[:8])
	seed[19]++
	k1 := sha1.Sum(seed)
	seed[19] += 2
	k2 := sha1.Sum(seed)
	c, err := des.NewTripleDESCipher(append(k1[:], k2[:4]...))
	if err != nil {
		return "", bad
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(c, iv).CryptBlocks(out, data)
	n := int(out[len(out)-1])
	if n < 1 || n > des.BlockSize {
		return "", bad
	}
	return string(bytes.TrimRight(out[:len(out)-n], "\x00")), nil
}

// ---- Cisco AnyConnect (.xml)

func parseAnyConnect(text string) (links.Result, error) {
	var res links.Result
	var p struct {
		Hosts []struct {
			Name     string `xml:"HostName"`
			Address  string `xml:"HostAddress"`
			Group    string `xml:"UserGroup"`
			Protocol struct {
				Name string `xml:",chardata"`
			} `xml:"PrimaryProtocol"`
		} `xml:"ServerList>HostEntry"`
	}
	d := xml.NewDecoder(strings.NewReader(text))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // it is UTF-8 by now, whatever it says
	if err := d.Decode(&p); err != nil {
		return res, errors.New("the AnyConnect profile isn't valid")
	}
	if len(p.Hosts) == 0 {
		return res, errors.New("the AnyConnect profile has no server in it")
	}
	if len(p.Hosts) > links.MaxNodes {
		return res, fmt.Errorf("more than %d servers; import fewer at a time", links.MaxNodes)
	}
	for _, h := range p.Hosts {
		server := strings.TrimSpace(nonEmpty(strings.TrimSpace(h.Address), h.Name))
		name := nonEmpty(strings.TrimSpace(h.Name), server)
		if strings.EqualFold(strings.TrimSpace(h.Protocol.Name), "IPsec") {
			skip(&res, name, "AnyConnect over IPsec isn't supported")
			continue
		}
		if g := strings.TrimSpace(h.Group); g != "" {
			server = strings.TrimRight(server, "/") + "/" + g
		}
		add(&res, links.Node{Name: name, Protocol: "openconnect", Options: map[string]any{"type": "openconnect", "server": server}})
	}
	return res, nil
}

// ---- Windows phonebook (.pbk)

// The values of VpnStrategy (RASENTRY.dwVpnStrategy in ras.h).
var strategies = map[string]string{
	"0": "ikev2", "7": "ikev2", "8": "ikev2", "14": "ikev2", // automatic, IKEv2 only, IKEv2 first, IKEv2 then SSTP
	"5": "sstp", "6": "sstp", "12": "sstp", "13": "sstp", // SSTP only, SSTP first, and after PPTP or L2TP
}

func parsePhonebook(text string) (links.Result, error) {
	var res links.Result
	for _, s := range readINI(text) {
		host := s.keys["phonenumber"]
		if s.keys["vpnstrategy"] == "" || host == "" {
			continue
		}
		if len(res.Nodes)+len(res.Skipped) >= links.MaxNodes {
			return links.Result{}, fmt.Errorf("more than %d servers; import fewer at a time", links.MaxNodes)
		}
		protocol, ok := strategies[s.keys["vpnstrategy"]]
		if !ok {
			skip(&res, s.name, "PPTP and L2TP aren't supported")
			continue
		}
		if s.keys["customauthkey"] == "13" { // EAP-TLS
			skip(&res, s.name, "the certificate it signs in with is in Windows, not in the file")
			continue
		}
		o := map[string]any{"type": protocol + "-client", "server": host}
		if protocol == "sstp" {
			o["tls"] = map[string]any{"enabled": true}
		}
		add(&res, links.Node{Name: s.name, Protocol: protocol, Options: o})
	}
	if len(res.Nodes)+len(res.Skipped) == 0 {
		return res, errors.New("the phonebook has no VPN in it")
	}
	return res, nil
}
