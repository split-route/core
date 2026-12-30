package status

import "time"

// SpeedTests stands in Connection.App for the speed tests the service itself makes (core's Instance.SpeedTests).
const SpeedTests = ":speed-tests"

// Connection is one connection the engine carries, or carried. One that a rule refused never becomes one (see [Blocked]).
type Connection struct {
	ID      string
	Network string // tcp, udp or icmp
	// Host is the name asked for, empty when only the address is known; Address is empty when only the server looks the name up.
	Host, Address string
	Port          uint16
	Source        string // the address it came from: this device's own, or a device that uses the shared proxy
	App           string // the path of the program that opened it (on Android its package name), empty when unknown
	Protocol      string // what the traffic was read as (tls, http, quic, ...), empty when unknown

	// Rule is what decided: "list" (List is its name), "local", "bypass" or "default", as RouteTest says it.
	Rule, List string
	Direct     bool   // it went straight out
	Tunnel     string // the ID of the tunnel it went through; empty when direct, or when Pooled
	Pooled     bool   // it goes through auto select's set of servers, and which one is not known: it is not dialed yet

	Up, Down int64
	Started  time.Time
	Closed   time.Time // zero while it is open
}

// Blocked is a request that a rule refused, and how often it was made. Host, Address, App, Rule and List are as in [Connection]; Rule can
// also be "stun", "dns_bypass", "ipv6" or "quic", the settings that block those.
type Blocked struct {
	ID                     string
	Network, Host, Address string
	Port                   uint16
	App                    string
	Protocol               string // what it was read as (tls, http, quic, ...), when it could be
	Rule, List             string
	Count                  int64 // about how many attempts: a socket that tries again within seconds counts once
	First, Last            time.Time
}
