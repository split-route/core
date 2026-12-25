package speedtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"time"
)

const (
	packetGap  = 30 * time.Millisecond
	packetWait = 1500 * time.Millisecond // for the answers still on their way after the last packet
	stunSize   = 20
)

// loss sends small UDP packets to a server that answers each one and returns the percentage that got no answer, or -1 when no server
// answers at all: a tunnel that carries no UDP has no packet loss to speak of. HTTP can't show it: TCP sends what was lost again.
func (t Test) loss(ctx context.Context) float64 {
	for _, addr := range t.Echo {
		if p, ok := t.lossAt(ctx, addr); ok {
			return p
		}
	}
	return -1
}

func (t Test) lossAt(ctx context.Context, addr string) (float64, bool) {
	dialCtx, cancel := context.WithTimeout(ctx, t.Wait)
	defer cancel()
	c, err := t.Dial(dialCtx, "udp", addr)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()

	// A STUN binding request (RFC 8489): the type, no attributes, the cookie, then an ID that the answer repeats. The ID's first
	// bytes are this run's and its last four the packet's number.
	var packet [stunSize]byte
	packet[1] = 1
	copy(packet[4:], []byte{0x21, 0x12, 0xA4, 0x42})
	_, _ = rand.Read(packet[8:16])
	send := func(n int) error {
		p := packet
		binary.BigEndian.PutUint32(p[16:], uint32(n))
		_, err := c.Write(p[:])
		return err
	}
	var mu sync.Mutex
	seen := map[uint32]bool{} // an answer that comes twice is one
	came := make(chan struct{}, 1)
	go read(c, packet, func(n uint32) {
		mu.Lock()
		seen[n] = true
		mu.Unlock()
		select {
		case came <- struct{}{}:
		default:
		}
	})
	wait := func(d time.Duration, enough func() bool) bool {
		timer := time.NewTimer(d)
		defer timer.Stop()
		for !enough() {
			select {
			case <-came:
			case <-timer.C:
				return enough()
			case <-ctx.Done():
				return false
			}
		}
		return true
	}
	count := func(from, to int) int {
		mu.Lock()
		defer mu.Unlock()
		k := 0
		for n := from; n < to; n++ {
			if seen[uint32(n)] {
				k++
			}
		}
		return k
	}

	// The first ones, not counted, open the way (a tunnel sets its UDP up on the first packet) and say whether anyone answers.
	const open = 3
	answered := false
	for n := 0; n < open && !answered; n++ {
		if send(n) != nil {
			return 0, false
		}
		answered = wait(time.Second, func() bool { return count(0, open) > 0 })
	}
	if !answered {
		return 0, false
	}
	ticker := time.NewTicker(packetGap)
	defer ticker.Stop()
	for n := open; n < open+t.Packets; n++ {
		_ = send(n) // one that this side could not send is lost like the others
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return 0, false
		}
	}
	wait(packetWait, func() bool { return count(open, open+t.Packets) == t.Packets })
	if ctx.Err() != nil {
		return 0, false
	}
	return 100 * float64(t.Packets-count(open, open+t.Packets)) / float64(t.Packets), true
}

// read hands over the number of every answer to this run's packets until c is closed.
func read(c net.Conn, sent [stunSize]byte, got func(uint32)) {
	buf := make([]byte, 1500)
	for fails := 0; fails < 10; {
		n, err := c.Read(buf)
		if err != nil {
			fails++ // a refusal of one packet (ICMP) is not the end of the socket
			continue
		}
		if n >= stunSize && buf[0] == 1 && buf[1] == 1 && bytes.Equal(buf[4:16], sent[4:16]) {
			got(binary.BigEndian.Uint32(buf[16:]))
		}
	}
}
