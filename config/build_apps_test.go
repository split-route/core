package config

import (
	"slices"
	"testing"
)

// Android's tun leaves the excluded applications out; elsewhere the field is ignored (sing-box has no such option there).
func TestBuildExcludesAppsFromAndroidTunOnly(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.ExcludeApps = []string{"org.example.bank", "org.example.game"}
	tunIn := func() map[string]any {
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range parse(t, b)["inbounds"].([]any) {
			if in := x.(map[string]any); in["type"] == "tun" {
				return in
			}
		}
		t.Fatal("no tun inbound")
		return nil
	}
	defer func(g string) { goos = g }(goos)
	goos = "darwin"
	if _, ok := tunIn()["exclude_package"]; ok {
		t.Error("exclude_package outside Android")
	}
	goos = "android"
	got, _ := tunIn()["exclude_package"].([]any)
	if len(got) != 2 || !slices.Equal([]string{got[0].(string), got[1].(string)}, c.ExcludeApps) {
		t.Errorf("exclude_package = %v", got)
	}
}
