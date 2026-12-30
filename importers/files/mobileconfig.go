package files

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/split-route/core/importers/links"
	"github.com/split-route/core/importers/openvpn"
)

type dict map[string]any

func (d dict) str(k string) string {
	switch v := d[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case []byte:
		return string(v)
	case int64:
		return fmt.Sprint(v)
	}
	return ""
}

// flag is a boolean, which profiles also write as 0 and 1.
func (d dict) flag(k string) bool {
	switch v := d[k].(type) {
	case bool:
		return v
	case int64:
		return v != 0
	case string:
		return v == "1" || strings.EqualFold(v, "true")
	}
	return false
}

func (d dict) dict(k string) dict {
	m, _ := d[k].(map[string]any)
	return m
}

func (d dict) int(k string) int64 {
	n, _ := d[k].(int64)
	return n
}

// profile is what the payloads of a configuration profile share: certificates, by the UUID a VPN refers to them with.
type profile struct {
	identities map[string]dict
	enrolled   map[string]bool // identities the device would ask a server for (SCEP, ACME)
	ca         []string
	password   string
}

// parseMobileConfig reads the VPNs of an Apple configuration profile. Its other payloads (Wi-Fi, mail, restrictions) are not ours. The
// certificate authorities in it are given to its own servers and to nothing else on the device.
func parseMobileConfig(data []byte, password string) (links.Result, error) {
	var res links.Result
	v, err := parsePlist(data)
	if err != nil {
		return res, err
	}
	m, _ := v.(map[string]any)
	root := dict(m)
	if root["EncryptedPayloadContent"] != nil {
		return res, errors.New("the profile is encrypted for one device")
	}
	content, _ := root["PayloadContent"].([]any)
	p := profile{identities: map[string]dict{}, enrolled: map[string]bool{}, password: password}
	var vpns []dict
	for _, c := range content {
		m, _ := c.(map[string]any)
		d := dict(m)
		switch d.str("PayloadType") {
		case "com.apple.vpn.managed", "com.apple.vpn.managed.applayer", "com.apple.vpn.managed.appmapping":
			if d.str("VPNType") != "" {
				vpns = append(vpns, d)
			}
		case "com.apple.security.pkcs12":
			p.identities[d.str("PayloadUUID")] = d
		case "com.apple.security.scep", "com.apple.security.acme", "com.apple.ADCertificate.managed":
			p.enrolled[d.str("PayloadUUID")] = true
		case "com.apple.security.root", "com.apple.security.pkcs1", "com.apple.security.pem":
			raw, _ := d["PayloadContent"].([]byte)
			if text, c := certificatePEM(raw); c != nil && c.IsCA {
				p.ca = append(p.ca, text)
			}
		}
	}
	if len(vpns) == 0 {
		return res, errors.New("the profile has no VPN in it")
	}
	if len(vpns) > links.MaxNodes {
		return res, fmt.Errorf("more than %d servers; import fewer at a time", links.MaxNodes)
	}
	for _, d := range vpns {
		name := nonEmpty(d.str("UserDefinedName"), d.str("PayloadDisplayName"), root.str("PayloadDisplayName"), "VPN")
		var err error
		switch t := d.str("VPNType"); t {
		case "IKEv2":
			err = p.ikev2(&res, name, d.dict("IKEv2"))
		case "IPSec":
			err = p.ikev1(&res, name, d.dict("IPSec"))
		case "VPN", "TransparentProxy":
			err = p.app(&res, name, d)
		case "L2TP", "PPTP", "AlwaysOn":
			err = fmt.Errorf("%s isn't supported", t)
		default:
			err = fmt.Errorf("the VPN type %q isn't supported", t)
		}
		if errors.Is(err, errPasswordNeeded) || errors.Is(err, errPasswordWrong) {
			return links.Result{}, err
		}
		if err != nil {
			skip(&res, name, "%s", err)
		}
	}
	return res, nil
}

// identity is the client certificate a VPN names, or an error that says why there is none to use.
func (p *profile) identity(uuid string) (identity, error) {
	if uuid == "" {
		return identity{}, errors.New("it signs in with a certificate, and names none")
	}
	if p.enrolled[uuid] {
		return identity{}, errors.New("its certificate is made for the device when the profile is installed, so the file doesn't have it")
	}
	d, ok := p.identities[uuid]
	if !ok {
		return identity{}, errors.New("the certificate it signs in with isn't in the file")
	}
	raw, _ := d["PayloadContent"].([]byte)
	id, err := readIdentity(raw, d.str("Password"))
	if errors.Is(err, errPasswordNeeded) || errors.Is(err, errPasswordWrong) {
		return readIdentity(raw, p.password)
	}
	return id, err
}

func (p *profile) authorities(o map[string]any) {
	if len(p.ca) > 0 {
		o["certificate"] = strings.Join(p.ca, "")
	}
}

func (p *profile) ikev2(res *links.Result, name string, d dict) error {
	server := d.str("RemoteAddress")
	o := map[string]any{"type": "ikev2-client", "server": server}
	if id := d.str("RemoteIdentifier"); !strings.EqualFold(id, server) {
		set(o, "remote_id", id)
	}
	set(o, "local_id", d.str("LocalIdentifier"))
	n := links.Node{Name: name, Protocol: "ikev2", Options: o}
	eap, method := d.flag("ExtendedAuthEnabled"), d.str("AuthenticationMethod")
	cert := d.str("PayloadCertificateUUID")
	switch {
	case method == "SharedSecret" && eap:
		return errors.New("it signs in with a shared secret and a user name together, which the engine can't do")
	case method == "SharedSecret":
		key := d.str("SharedSecret")
		if key == "" {
			return errors.New("its shared secret isn't in the file")
		}
		o["pre_shared_key"] = key
	case eap && cert == "":
		n.Username, n.Password = d.str("AuthName"), d.str("AuthPassword")
	case eap || method == "Certificate":
		id, err := p.identity(cert)
		if err != nil {
			return err
		}
		if eap {
			e := map[string]any{"client_certificate": id.cert, "client_key": id.key}
			set(e, "identity", d.str("AuthName"))
			p.authorities(e)
			o["eap_tls"] = e
		} else {
			o["client_certificate"], o["client_key"] = id.cert, id.key
		}
	default:
		return fmt.Errorf("the sign-in method %q isn't supported", method)
	}
	if method != "SharedSecret" {
		p.authorities(o)
	}
	for key, k := range map[string]string{"ike_proposals": "IKESecurityAssociationParameters", "esp_proposals": "ChildSecurityAssociationParameters"} {
		s, err := appleProposal(d.dict(k), key == "ike_proposals")
		if err != nil {
			return err
		}
		if s != "" {
			o[key] = []any{s}
		}
	}
	if m := d.int("MTU"); m >= 1280 && m <= 1400 {
		o["mtu"] = m
	}
	add(res, n)
	return nil
}

var (
	appleEncryption = map[string]string{"": "aes256", "AES-128": "aes128", "AES-256": "aes256", "AES-128-GCM": "aes128gcm16", "AES-256-GCM": "aes256gcm16", "ChaCha20Poly1305": "chacha20poly1305"}
	appleIntegrity  = map[string]string{"": "sha256", "SHA1-96": "sha1", "SHA1-160": "sha1", "SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512"}
	appleGroups     = map[int64]string{0: "modp2048", 2: "modp1024", 14: "modp2048", 15: "modp3072", 16: "modp4096", 19: "ecp256", 20: "ecp384", 21: "ecp521", 31: "curve25519"}
)

// appleProposal is the engine's word for a profile's security parameters, or "" when the ones the engine offers by itself include them.
func appleProposal(d dict, ike bool) (string, error) {
	if len(d) == 0 {
		return "", nil
	}
	enc, integrity, group := d.str("EncryptionAlgorithm"), d.str("IntegrityAlgorithm"), d.int("DiffieHellmanGroup")
	e, ok1 := appleEncryption[enc]
	i, ok2 := appleIntegrity[integrity]
	g, ok3 := appleGroups[group]
	if !ok1 || !ok2 || !ok3 {
		return "", fmt.Errorf("its encryption (%s, %s, group %d) isn't supported", enc, integrity, group)
	}
	if i != "sha1" && g != "modp1024" {
		return "", nil
	}
	aead := strings.Contains(e, "gcm") || strings.Contains(e, "poly")
	switch {
	case !aead:
		e += "-" + i
	case ike:
		e += "-prf" + i
	}
	if !ike {
		return e + "-" + g + "-none", nil // the first exchange has no group of its own
	}
	return e + "-" + g, nil
}

// ikev1 reads Apple's "IPSec" type: Cisco's IKEv1 with a user name (XAUTH).
func (p *profile) ikev1(res *links.Result, name string, d dict) error {
	o := map[string]any{"type": "ikev1-client", "server": d.str("RemoteAddress")}
	n := links.Node{Name: name, Protocol: "ikev1", Options: o}
	switch method := d.str("AuthenticationMethod"); method {
	case "SharedSecret", "":
		key := d.str("SharedSecret")
		if key == "" {
			return errors.New("its shared secret isn't in the file")
		}
		group := d.str("LocalIdentifier")
		if strings.HasSuffix(group, "[hybrid]") {
			return errors.New("hybrid authentication isn't supported")
		}
		o["pre_shared_key"] = key
		set(o, "group", group)
	case "Certificate":
		id, err := p.identity(d.str("PayloadCertificateUUID"))
		if err != nil {
			return err
		}
		o["client_certificate"], o["client_key"] = id.cert, id.key
		p.authorities(o)
	default:
		return fmt.Errorf("the sign-in method %q isn't supported", method)
	}
	if _, set := d["XAuthEnabled"]; set && !d.flag("XAuthEnabled") {
		o["xauth"] = false
	} else {
		n.Username, n.Password = d.str("XAuthName"), d.str("XAuthPassword")
	}
	add(res, n)
	return nil
}

// app reads a VPN of another vendor's app, for the apps whose protocol the engine speaks.
func (p *profile) app(res *links.Result, name string, d dict) error {
	vpn, vendor := d.dict("VPN"), d.dict("VendorConfig")
	switch sub := d.str("VPNSubType"); {
	case strings.HasPrefix(sub, "com.wireguard."):
		r, err := links.Parse([]byte(vendor.str("WgQuickConfig")))
		if err != nil {
			return err
		}
		if len(r.Nodes) == 1 {
			r.Nodes[0].Name = name
		}
		res.Nodes = append(res.Nodes, r.Nodes...)
		res.Skipped = append(res.Skipped, r.Skipped...)
	case strings.HasPrefix(sub, "net.openvpn."):
		return p.openVPN(res, name, vendor, vpn)
	case strings.HasPrefix(sub, "com.cisco.anyconnect"):
		o := map[string]any{"type": "openconnect", "server": vpn.str("RemoteAddress")}
		set(o, "auth_group", vendor.str("Group"))
		add(res, links.Node{Name: name, Protocol: "openconnect", Options: o, Username: vpn.str("AuthName"), Password: vpn.str("AuthPassword")})
	default:
		return fmt.Errorf("it belongs to the app %q, which isn't supported", sub)
	}
	return nil
}

var directiveRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// openVPN writes OpenVPN Connect's settings back as the profile they were made from: each key is a directive and its value the arguments,
// "NOARGS" when it has none; a file's text has its line breaks as \n, and a repeated directive has a number (remote.1).
func (p *profile) openVPN(res *links.Result, name string, vendor, vpn dict) error {
	var b strings.Builder
	keys := slices.SortedFunc(maps.Keys(vendor), func(a, b string) int {
		if len(a) != len(b) && strings.Contains(a, ".") && strings.Contains(b, ".") {
			return len(a) - len(b) // remote.2 before remote.10
		}
		return strings.Compare(a, b)
	})
	for _, k := range keys {
		directive, _, _ := strings.Cut(k, ".")
		if strings.HasPrefix(k, "vpn-on-demand") {
			continue
		}
		if !directiveRe.MatchString(directive) {
			return fmt.Errorf("the OpenVPN setting %q isn't valid", k)
		}
		v := strings.TrimSpace(strings.ReplaceAll(vendor.str(k), `\n`, "\n"))
		switch {
		case strings.Contains(v, "\n"):
			fmt.Fprintf(&b, "<%s>\n%s\n</%s>\n", directive, v, directive)
		case v == "NOARGS" || v == "":
			fmt.Fprintln(&b, directive)
		default:
			fmt.Fprintln(&b, directive, v)
		}
	}
	if uuid := vpn.str("PayloadCertificateUUID"); uuid != "" {
		id, err := p.identity(uuid)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "<cert>\n%s</cert>\n<key>\n%s</key>\n", id.cert, id.key)
	}
	text := b.String()
	parsed, err := openvpn.Parse([]byte(text))
	if err != nil {
		return err
	}
	n := links.Node{Name: name, Protocol: "openvpn", Profile: text, Username: vpn.str("AuthName"), Password: vpn.str("AuthPassword")}
	if len(parsed.Remotes) > 0 {
		n.Server = parsed.Remotes[0]
	}
	res.Nodes = append(res.Nodes, n)
	return nil
}

// bareHost is an address without the port some files put after it.
func bareHost(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}
