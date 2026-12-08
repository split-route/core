package core

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
)

type member = func(context.Context, *mDNS.Msg) (*mDNS.Msg, error)

func answer(ip string, rcode int) member {
	return func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		r := new(mDNS.Msg)
		r.SetRcode(q, rcode)
		if ip != "" {
			r.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: "example.com.", Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}
		}
		return r, nil
	}
}

func failing(_ context.Context, _ *mDNS.Msg) (*mDNS.Msg, error) {
	return nil, errors.New("read: connection reset by peer")
}

func hanging(ctx context.Context, _ *mDNS.Msg) (*mDNS.Msg, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func counted(n *atomic.Int32, m member) member {
	return func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) { n.Add(1); return m(ctx, q) }
}

func ask(t *testing.T, stagger time.Duration, ms ...member) (string, error) {
	t.Helper()
	q := new(mDNS.Msg)
	q.SetQuestion("example.com.", mDNS.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := exchangeChain(ctx, q, ms, stagger)
	if err != nil {
		return "", err
	}
	if len(r.Answer) == 0 {
		return mDNS.RcodeToString[r.Rcode], nil
	}
	return r.Answer[0].(*mDNS.A).A.String(), nil
}

func TestChainUsesTheFirstMemberThatAnswers(t *testing.T) {
	var second atomic.Int32
	if got, err := ask(t, time.Hour, answer("203.0.113.1", mDNS.RcodeSuccess), counted(&second, answer("203.0.113.2", mDNS.RcodeSuccess))); err != nil || got != "203.0.113.1" {
		t.Fatalf("got %q, %v", got, err)
	}
	if second.Load() != 0 {
		t.Error("the second member was asked though the first answered")
	}
}

// A reset (the error that started this) or a block-page answer hands over to the next member at once, without waiting the stagger.
func TestChainFailsOverOnAResetOrABlockedAnswer(t *testing.T) {
	for name, first := range map[string]member{
		"reset":         failing,
		"block page":    answer("10.10.34.35", mDNS.RcodeSuccess),
		"loopback":      answer("127.0.0.1", mDNS.RcodeSuccess),
		"unspecified":   answer("0.0.0.0", mDNS.RcodeSuccess),
		"server failed": answer("", mDNS.RcodeServerFailure),
		"refused":       answer("", mDNS.RcodeRefused),
	} {
		began := time.Now()
		got, err := ask(t, time.Hour, first, answer("203.0.113.2", mDNS.RcodeSuccess))
		if err != nil || got != "203.0.113.2" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
		if time.Since(began) > time.Second {
			t.Errorf("%s: waited for the stagger", name)
		}
	}
}

// A name that doesn't exist is an answer, not a failure: the next resolver would say the same.
func TestChainTakesNXDOMAIN(t *testing.T) {
	var second atomic.Int32
	if got, err := ask(t, time.Hour, answer("", mDNS.RcodeNameError), counted(&second, answer("203.0.113.2", mDNS.RcodeSuccess))); err != nil || got != "NXDOMAIN" || second.Load() != 0 {
		t.Fatalf("got %q, %v, second asked %d times", got, err, second.Load())
	}
}

// A member that never answers (UDP dropped) gets the stagger, then the next is asked while it still waits.
func TestChainAsksTheNextWhenAMemberHangs(t *testing.T) {
	began := time.Now()
	if got, err := ask(t, 50*time.Millisecond, hanging, answer("203.0.113.2", mDNS.RcodeSuccess)); err != nil || got != "203.0.113.2" {
		t.Fatalf("got %q, %v", got, err)
	}
	if d := time.Since(began); d < 50*time.Millisecond || d > time.Second {
		t.Errorf("answered after %v, want just past the stagger", d)
	}
}

func TestChainFailsWhenEveryMemberFails(t *testing.T) {
	if _, err := ask(t, time.Millisecond, failing, answer("10.10.34.34", mDNS.RcodeSuccess), failing); err == nil {
		t.Fatal("no usable answer must be an error")
	}
}
