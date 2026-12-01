package killswitch

import (
	"errors"
	"runtime"
)

// Switch is what the supervisor needs (supervisor.KillSwitch): the platform packages never import the supervisor.
type Switch interface {
	Set(on, lan bool) error
	Restore()
	Status() (armed bool, err string)
}

// New is the kill switch of this OS. An OS with none gets one that refuses to arm: asking for protection that can't be given
// fails the apply, so the VPN never comes up believing it is protected. Turning it off always works.
// anchor is the pf anchor (see Anchor).
func New(stateDir, anchor string) Switch {
	if runtime.GOOS == "darwin" {
		return NewPF(stateDir, anchor)
	}
	return unsupported{}
}

type unsupported struct{}

var errUnsupported = errors.New("kill switch: not supported on this system yet")

func (unsupported) Set(on, _ bool) error {
	if on {
		return errUnsupported
	}
	return nil
}
func (unsupported) Restore()               {}
func (unsupported) Status() (bool, string) { return false, "" }
