package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/split-route/core/ikev1"
)

// IKEv1Type is the engine's own endpoint type for IKEv1: sing-box has none.
const IKEv1Type = "ikev1-client"

// IKEv1 are the options of an ikev1 tunnel. Username and password are added in memory when it starts.
type IKEv1 struct {
	Server            string   `json:"server"`
	ServerPort        uint16   `json:"server_port,omitempty"`
	NATPort           uint16   `json:"nat_traversal_port,omitempty"`
	Mode              string   `json:"mode,omitempty"`
	Group             string   `json:"group,omitempty"`
	LocalID           string   `json:"local_id,omitempty"`
	RemoteID          string   `json:"remote_id,omitempty"`
	PreSharedKey      string   `json:"pre_shared_key,omitempty"`
	Certificate       Text     `json:"certificate,omitempty"`
	ClientCertificate Text     `json:"client_certificate,omitempty"`
	ClientKey         Text     `json:"client_key,omitempty"`
	XAuth             *bool    `json:"xauth,omitempty"` // on when left out
	Username          string   `json:"username,omitempty"`
	Password          string   `json:"password,omitempty"`
	IKEProposals      []string `json:"ike_proposals,omitempty"`
	ESPProposals      []string `json:"esp_proposals,omitempty"`
	WeakCrypto        bool     `json:"weak_crypto,omitempty"`
	MTU               int      `json:"mtu,omitempty"`
	DPDInterval       Duration `json:"dpd_interval,omitempty"`
	IKELifetime       Duration `json:"ike_lifetime,omitempty"`
	ChildLifetime     Duration `json:"child_lifetime,omitempty"`
}

// Text is PEM as one string or a list of its lines, as sing-box takes it.
type Text string

func (t *Text) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*t = Text(strings.Join(stringList(v), "\n"))
	return nil
}

// Duration is written "30s", "1h".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`a time is written like "30s" or "1h"`)
	}
	v, err := time.ParseDuration(s)
	*d = Duration(v)
	return err
}

// Client are the settings of the IKEv1 client, without its ways to the network.
func (o IKEv1) Client() ikev1.Options {
	return ikev1.Options{
		Server: o.Server, Port: o.ServerPort, NATPort: o.NATPort, Mode: o.Mode, Group: o.Group, LocalID: o.LocalID, RemoteID: o.RemoteID,
		PreSharedKey: o.PreSharedKey, ClientCertificate: string(o.ClientCertificate), ClientKey: string(o.ClientKey), Certificate: string(o.Certificate),
		XAuth: o.XAuth == nil || *o.XAuth, Username: o.Username, Password: o.Password,
		IKEProposals: o.IKEProposals, ESPProposals: o.ESPProposals, WeakCrypto: o.WeakCrypto, MTU: o.MTU,
		DPDInterval: time.Duration(o.DPDInterval), IKELifetime: time.Duration(o.IKELifetime), ChildLifetime: time.Duration(o.ChildLifetime),
	}
}

var ikev1Keys = foldedSet(map[string]bool{
	"type": true, "tag": true, "domain_resolver": true, "detour": true, "system": true,
	"server": true, "server_port": true, "nat_traversal_port": true, "mode": true, "group": true, "local_id": true, "remote_id": true,
	"pre_shared_key": true, "certificate": true, "client_certificate": true, "client_key": true, "xauth": true, "username": true, "password": true,
	"ike_proposals": true, "esp_proposals": true, "weak_crypto": true, "mtu": true, "dpd_interval": true, "ike_lifetime": true, "child_lifetime": true,
})

// checkIKEv1 refuses IKEv1 options that can't run: one endpoint that fails to start takes every tunnel down with it.
func checkIKEv1(o map[string]any) error {
	if err := checkServer(o); err != nil {
		return err
	}
	for k := range o {
		if !ikev1Keys[canonicalKey(k)] {
			return fmt.Errorf("IKEv1 has no option %q", k)
		}
	}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	var v IKEv1
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	return ikev1.Check(v.Client())
}

// IKEv1SignsInWithoutUser is whether the server asks for no user name (XAUTH is off).
func IKEv1SignsInWithoutUser(o map[string]any) bool {
	v, _ := getFold(o, "xauth")
	return v == false
}
