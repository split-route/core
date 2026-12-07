package supervisor

import "testing"

func TestProviderKeyNamesOnlyKnownNetworks(t *testing.T) {
	for in, want := range map[string]string{
		"Cloudflare, Inc. Cloudflare": "cloudflare",
		"Hetzner Online GmbH":         "hetzner",
		"Microsoft Corporation":       "azure",
		"AMAZON-02 Amazon.com, Inc.":  "amazon",
		"DigitalOcean, LLC":           "digitalocean",
		"Some Local ISP":              "",
		"":                            "",
		"Google LLC":                  "google",
		"OVH SAS":                     "ovh",
	} {
		if got := providerKey(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestParseExitReadsTheNetworkOfAnIpwhoAnswer(t *testing.T) {
	e, err := parseExit([]byte(`{"ip":"1.1.1.1","country_code":"AU","connection":{"asn":13335,"org":"Cloudflare, Inc.","isp":"Cloudflare, Inc."}}`))
	if err != nil || e.Provider != "cloudflare" || e.Country != "AU" {
		t.Fatalf("%+v %v", e, err)
	}
}
