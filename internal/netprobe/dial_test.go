package netprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func opErr(err error) error {
	return &net.OpError{Op: "dial", Net: "tcp", Addr: nil, Err: err}
}

func TestClassifyDialError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want DialOutcome
	}{
		{"nil", nil, OutcomeConnected},
		{"refused", opErr(syscall.ECONNREFUSED), OutcomeRefused},
		{"reset", opErr(syscall.ECONNRESET), OutcomeRefused},
		{"host unreachable", opErr(syscall.EHOSTUNREACH), OutcomeUnreachable},
		{"net unreachable", opErr(syscall.ENETUNREACH), OutcomeUnreachable},
		{"deadline", opErr(os.ErrDeadlineExceeded), OutcomeTimeout},
		{"context deadline", context.DeadlineExceeded, OutcomeTimeout},
		{"wrapped context deadline", fmt.Errorf("dial: %w", context.DeadlineExceeded), OutcomeTimeout},
		{"dns", &net.DNSError{Err: "no such host", Name: "nope.invalid", IsNotFound: true}, OutcomeError},
		{"windows refused text", errors.New("dial tcp 10.0.0.1:80: connectex: No connection could be made because the target machine actively refused it."), OutcomeRefused},
		{"windows timeout text", errors.New("dial tcp 10.0.0.1:80: i/o timeout"), OutcomeTimeout},
		{"windows unreachable text", errors.New("dial tcp 10.0.0.1:80: connectex: A socket operation was attempted to an unreachable network."), OutcomeUnreachable},
		{"opaque", errors.New("something else entirely"), OutcomeError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyDialError(tc.err); got != tc.want {
				t.Fatalf("ClassifyDialError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestDialOutcomeHostAnswered(t *testing.T) {
	answered := map[DialOutcome]bool{
		OutcomeConnected:   true,
		OutcomeRefused:     true,
		OutcomeTimeout:     false,
		OutcomeUnreachable: false,
		OutcomeError:       false,
	}
	for outcome, want := range answered {
		if got := outcome.HostAnswered(); got != want {
			t.Errorf("%q.HostAnswered() = %v, want %v", outcome, got, want)
		}
		if outcome.Describe() == "" {
			t.Errorf("%q has no description", outcome)
		}
	}
}

// stubDialer is a minimal Dialer used only by this file; the shared fakes live
// in internal/netprobe/fake.
type stubDialer struct {
	err  error
	conn net.Conn
}

func (s stubDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return s.conn, s.err
}

type nopConn struct{ net.Conn }

func (nopConn) Close() error { return nil }

func TestProbeTCP(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	tick := func() time.Time {
		clock = clock.Add(25 * time.Millisecond)
		return clock
	}

	outcome, elapsed, err := ProbeTCP(context.Background(), stubDialer{conn: nopConn{}}, "tcp", "10.0.0.5:80", time.Second, tick)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if outcome != OutcomeConnected {
		t.Fatalf("outcome = %q, want %q", outcome, OutcomeConnected)
	}
	if elapsed != 25*time.Millisecond {
		t.Fatalf("elapsed = %v, want 25ms", elapsed)
	}

	outcome, _, err = ProbeTCP(context.Background(), stubDialer{err: opErr(syscall.ECONNREFUSED)}, "tcp", "10.0.0.5:80", time.Second, tick)
	if outcome != OutcomeRefused {
		t.Fatalf("outcome = %q, want %q", outcome, OutcomeRefused)
	}
	if err == nil {
		t.Fatal("expected the underlying dial error to be returned alongside the outcome")
	}
}

func TestProbeTCPHonoursTimeout(t *testing.T) {
	blocked := make(chan struct{})
	defer close(blocked)
	d := dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case <-ctx.Done():
			return nil, opErr(os.ErrDeadlineExceeded)
		case <-blocked:
			return nil, errors.New("test finished")
		}
	})
	outcome, _, err := ProbeTCP(context.Background(), d, "tcp", "10.0.0.5:80", 10*time.Millisecond, nil)
	if outcome != OutcomeTimeout {
		t.Fatalf("outcome = %q, want %q (err %v)", outcome, OutcomeTimeout, err)
	}
}

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// A cancelled dial says nothing about the destination. Classified as an
// ordinary error it reaches the LAN check's "the packets disappear" branch and
// a Ctrl-C is reported as a firewall dropping traffic.
func TestClassifyDialErrorCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&net.Dialer{}).DialContext(ctx, "tcp", "192.0.2.1:9")
	if err == nil {
		t.Fatal("dialling with a cancelled context should fail")
	}
	if got := ClassifyDialError(err); got != OutcomeCancelled {
		t.Errorf("ClassifyDialError(%v) = %q, want %q", err, got, OutcomeCancelled)
	}
	if got := ClassifyDialError(&net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}); got != OutcomeCancelled {
		t.Errorf("wrapped context.Canceled = %q, want %q", got, OutcomeCancelled)
	}
	if OutcomeCancelled.Describe() == "" {
		t.Error("OutcomeCancelled has no description")
	}
}
