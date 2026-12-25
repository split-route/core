package speedtest

import (
	"context"
	"net"
	"testing"
	"time"
)

// echo answers STUN requests, twice each, except those that drop picks by their number.
func echo(t *testing.T, drop func(n byte) bool) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		for b := make([]byte, 100); ; {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if drop(b[n-1]) {
				continue
			}
			b[0], b[1] = 1, 1
			_, _ = c.WriteTo(b[:n], from)
			_, _ = c.WriteTo(b[:n], from)
		}
	}()
	return c.LocalAddr().String()
}

func TestLossCountsThePacketsWithNoAnswer(t *testing.T) {
	t.Parallel()
	silent := echo(t, func(byte) bool { return true })
	fifth := echo(t, func(n byte) bool { return n%5 == 4 })
	all := echo(t, func(byte) bool { return false })
	for name, c := range map[string]struct {
		echo []string
		want float64
	}{
		"none lost":                  {[]string{all}, 0},
		"one in five":                {[]string{fifth}, 20},
		"the next server is asked":   {[]string{silent, fifth}, 20},
		"nobody answers: not 100 %":  {[]string{silent}, -1},
		"no server to ask: no claim": {nil, -1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := Test{Dial: (&net.Dialer{}).DialContext, Echo: c.echo, Packets: 50, Wait: time.Second}.loss(context.Background())
			if got != c.want {
				t.Errorf("%v, want %v", got, c.want)
			}
		})
	}
}
