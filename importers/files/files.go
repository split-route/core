// Package files reads the files other VPN clients and administrators hand out, and turns the servers in them into tunnels to create:
// Apple configuration profiles (.mobileconfig, signed or not), strongSwan profiles (.sswan), Cisco VPN Client profiles (.pcf), Cisco
// AnyConnect profiles (.xml) and Windows phonebooks (.pbk). Anything else goes to importers/links.
//
// It fails closed like every importer here: a server is mapped completely or skipped with a reason that names what it asked for. The files
// are untrusted, and a profile's signature is not checked: Result.Signed only lets the app say so.
package files

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/links"
)

// MaxSize is the largest file read.
const MaxSize = 8 << 20

// Result is what a file holds.
type Result struct {
	links.Result
	// NeedsPassword: a certificate in the file opens with a password. Nothing was read; Parse again with it.
	NeedsPassword bool
	// Signed: the file carries a signature, which nobody checked.
	Signed bool
}

var (
	pcfRe = regexp.MustCompile(`(?mi)^\s*!?Host\s*=`)
	pbkRe = regexp.MustCompile(`(?mi)^\s*VpnStrategy\s*=`)
	secRe = regexp.MustCompile(`(?m)^\s*\[[^\]\r\n]+\]\s*$`)
)

// Parse reads a file. password opens the certificates (PKCS #12) in it, for a file that needs one.
func Parse(data []byte, password string) (Result, error) {
	if len(data) > MaxSize {
		return Result{}, errors.New("the file is larger than 8 MB")
	}
	res, err := parse(data, password)
	if errors.Is(err, errPasswordNeeded) {
		return Result{NeedsPassword: true, Signed: res.Signed}, nil
	}
	return res, err
}

func parse(data []byte, password string) (Result, error) {
	if inner, ok := unwrapSigned(data); ok {
		if !isPlist(inner) {
			return Result{}, errors.New("the signed file isn't a configuration profile")
		}
		r, err := parseMobileConfig(inner, password)
		return Result{Result: r, Signed: true}, err
	}
	if isPlist(data) {
		r, err := parseMobileConfig(data, password)
		return Result{Result: r}, err
	}
	if len(data) > 1 && data[0] == 0x30 && data[1] >= 0x80 {
		return Result{}, errors.New("this is a certificate or an encrypted file, not a server's configuration")
	}
	text := decodeText(data)
	var r links.Result
	var err error
	switch {
	case isSSwan(text):
		r, err = parseSSwan(text, password)
	case strings.HasPrefix(strings.TrimSpace(text), "<") && strings.Contains(text, "<AnyConnectProfile"):
		r, err = parseAnyConnect(text)
	case secRe.MatchString(text) && pbkRe.MatchString(text):
		r, err = parsePhonebook(text)
	case strings.Contains(strings.ToLower(text), "[main]") && pcfRe.MatchString(text):
		r, err = parsePCF(text)
	default:
		r, err = links.Parse([]byte(text))
	}
	return Result{Result: r}, err
}

func isPlist(data []byte) bool {
	head := data[:min(len(data), 1024)]
	return bytes.HasPrefix(data, []byte("bplist00")) || bytes.Contains(head, []byte("<plist"))
}

// unwrapSigned takes the content out of a CMS signed message (DER, BER or PEM). The signature is not checked.
func unwrapSigned(data []byte) (content []byte, ok bool) {
	if b, _ := pem.Decode(data); b != nil && (b.Type == "PKCS7" || b.Type == "CMS") {
		data = b.Bytes
	}
	if len(data) < 2 || data[0] != 0x30 {
		return nil, false
	}
	return signedContent(data)
}

// decodeText is a text file as UTF-8. Windows programs also write UTF-16 with a byte order mark.
func decodeText(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		return decodeUTF16(data[2:], binary.LittleEndian)
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		return decodeUTF16(data[2:], binary.BigEndian)
	}
	return strings.ToValidUTF8(strings.TrimPrefix(string(data), "\ufeff"), "\uFFFD")
}

// section is a part of an INI file. Keys are lower case; the last of a repeated one wins.
type section struct {
	name string
	keys map[string]string
}

func readINI(text string) []section {
	var out []section
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			out = append(out, section{name: line[1 : len(line)-1], keys: map[string]string{}})
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || len(out) == 0 {
			continue
		}
		// "!" in a .pcf marks a setting the person may not change.
		out[len(out)-1].keys[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(k), "!"))] = strings.TrimSpace(v)
	}
	return out
}

func skip(r *links.Result, label, format string, a ...any) {
	r.Skipped = append(r.Skipped, links.Skip{Label: label, Reason: fmt.Sprintf(format, a...)})
}

// add checks a server's options and adds it, or says why it can't run.
func add(r *links.Result, n links.Node) {
	b, err := marshal(n.Options)
	if err == nil {
		err = config.CheckTunnel(n.Protocol, b)
	}
	if err != nil {
		skip(r, n.Name, "%s", err)
		return
	}
	if n.Server == "" {
		if ep, err := config.TunnelEndpoint(n.Protocol, b); err == nil {
			n.Server = joinHostPort(ep.Host, ep.Port)
		}
	}
	r.Nodes = append(r.Nodes, n)
}
