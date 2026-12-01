package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// OpenConnectFlavors are the VPN families sing-box's OpenConnect client speaks.
var OpenConnectFlavors = []string{"anyconnect", "gp", "fortinet", "f5", "pulse", "nc"}

// checkOpenConnect refuses OpenConnect options the engine can't run safely. The server is an https host (a path is fine,
// the user info and the query are not), the flavor one of OpenConnectFlavors, and a token is a time or counter code
// (totp, hotp, stoken): oidc needs a browser the engine does not have.
func checkOpenConnect(o map[string]any) error {
	v, _ := getFold(o, "server")
	server, _ := v.(string)
	if _, err := openConnectServer(server); err != nil {
		return err
	}
	if fv, set := getFold(o, "flavor"); set && fv != "" {
		f, ok := fv.(string)
		if !ok {
			return errors.New("flavor must be text")
		}
		known := false
		for _, k := range OpenConnectFlavors {
			known = known || k == f
		}
		if !known {
			return fmt.Errorf("flavor %q is not one of %s", f, strings.Join(OpenConnectFlavors, ", "))
		}
	}
	if tv, set := getFold(o, "token"); set {
		tok, ok := tv.(map[string]any)
		if !ok {
			return errors.New("token must be an object")
		}
		mv, _ := getFold(tok, "mode")
		switch m, _ := mv.(string); m {
		case "", "totp", "hotp", "stoken":
		default:
			return fmt.Errorf("token mode %q needs a browser, which the engine does not have", m)
		}
	}
	return nil
}

// openConnectServer parses the server option the way sing-box does: an https host with an optional port and path.
func openConnectServer(server string) (*url.URL, error) {
	if server == "" {
		return nil, errors.New("the server's address is missing")
	}
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	if err != nil {
		return nil, fmt.Errorf("the server's address isn't valid: %w", err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("the server must be an https address")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the server's address must not carry a user, a query or a fragment")
	}
	return u, nil
}
