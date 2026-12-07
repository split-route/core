package supervisor

import "strings"

// providerKeys are the networks the app has a logo for, in the order they are looked for in the name of the network that owns an
// address ("AS13335 Cloudflare, Inc."). The app is given only the key.
var providerKeys = []struct{ key, word string }{
	{"cloudflare", "cloudflare"},
	{"azure", "microsoft"},
	{"azure", "azure"},
	{"amazon", "amazon"},
	{"oracle", "oracle"},
	{"hetzner", "hetzner"},
	{"ovh", "ovh"},
	{"fastly", "fastly"},
	{"digitalocean", "digitalocean"},
	{"digitalocean", "digital ocean"},
	{"alibaba", "alibaba"},
	{"google", "google"},
	{"starlink", "starlink"},
}

// providerKey is the key of the known network named in org, or "".
func providerKey(org string) string {
	org = strings.ToLower(org)
	for _, p := range providerKeys {
		if strings.Contains(org, p.word) {
			return p.key
		}
	}
	return ""
}
