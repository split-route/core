package mobile

import (
	"errors"
	"net"
	"testing"
)

type refusingPlatform struct{ Platform }

func (refusingPlatform) Protect(int32) error { return errors.New("refused") }

// Before the person allows the VPN, Android protects no socket: what runs with the VPN off must connect all the same.
func TestRefusedProtectionFailsOnlyABoundSocket(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	w := &platform{p: refusingPlatform{}}
	for bound, ok := range map[int]bool{0: true, 3: false} {
		c, err := (&net.Dialer{Control: w.BindControl(bound)}).Dial("tcp", l.Addr().String())
		if err == nil {
			_ = c.Close()
		}
		if (err == nil) != ok {
			t.Errorf("bound %d: %v", bound, err)
		}
	}
}
