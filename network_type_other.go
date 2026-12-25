//go:build !darwin

package core

import "os"

// interfaceKind reads what an interface is from sysfs. "" when it is none of config.NetworkTypes.
func interfaceKind(name string) string {
	if _, err := os.Stat("/sys/class/net/" + name + "/wireless"); err == nil {
		return "wifi"
	}
	if b, err := os.ReadFile("/sys/class/net/" + name + "/type"); err == nil && string(b) == "1\n" { // ARPHRD_ETHER
		return "ethernet"
	}
	return ""
}
