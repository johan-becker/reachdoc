package netprobe

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// DialOutcome is what happened when we tried to open a TCP connection. The
// distinction matters: a refused connection proves the host is alive and
// answering, a timeout usually means a packet was dropped by a firewall or the
// host does not exist.
type DialOutcome string

const (
	OutcomeConnected   DialOutcome = "connected"
	OutcomeRefused     DialOutcome = "refused"
	OutcomeTimeout     DialOutcome = "timeout"
	OutcomeUnreachable DialOutcome = "unreachable"
	// OutcomeCancelled means the attempt was abandoned before it finished,
	// which says nothing about the destination. It is kept apart from a
	// timeout because a cancelled dial otherwise looks exactly like a dropped
	// packet, and a dropped packet is diagnosed as a firewall.
	OutcomeCancelled DialOutcome = "cancelled"
	OutcomeError     DialOutcome = "error"
)

// Describe explains an outcome in the words a report uses.
func (o DialOutcome) Describe() string {
	switch o {
	case OutcomeConnected:
		return "connection accepted"
	case OutcomeRefused:
		return "connection refused (the host answered, but nothing is listening there)"
	case OutcomeTimeout:
		return "timed out (packets are being dropped, not rejected)"
	case OutcomeUnreachable:
		return "no route to the host"
	case OutcomeCancelled:
		return "the attempt was cancelled before it finished"
	default:
		return "the connection attempt failed"
	}
}

// HostAnswered reports whether the outcome proves something is at that address.
// A refusal is a reply, so it counts.
func (o DialOutcome) HostAnswered() bool {
	return o == OutcomeConnected || o == OutcomeRefused
}

// ClassifyDialError turns a dial error into an outcome.
//
// It matches errno values where the platform reports them (Unix, and Windows
// for the subset the net package translates) and falls back to matching the
// error text, because Windows reports WSA-prefixed errno values that do not
// compare equal to the syscall constants.
func ClassifyDialError(err error) DialOutcome {
	if err == nil {
		return OutcomeConnected
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return OutcomeTimeout
	}
	// A cancelled dial -- Ctrl-C, or a parent giving up -- carries no
	// information about the destination. net wraps it as an *OpError whose
	// inner error has no Timeout method, so without this it would fall all the
	// way through to OutcomeError and be reported as a dropped packet.
	if errors.Is(err, context.Canceled) {
		return OutcomeCancelled
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return OutcomeTimeout
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return OutcomeRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		return OutcomeUnreachable
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return OutcomeError
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"):
		return OutcomeRefused
	case strings.Contains(text, "unreachable"), strings.Contains(text, "no route"):
		return OutcomeUnreachable
	case strings.Contains(text, "timed out"), strings.Contains(text, "timeout"):
		return OutcomeTimeout
	}
	return OutcomeError
}

// ProbeTCP opens and immediately closes a TCP connection, reporting what
// happened and how long it took. It never returns an error for a failed
// connection: the outcome carries that information.
func ProbeTCP(ctx context.Context, d Dialer, network, address string, timeout time.Duration, now func() time.Time) (DialOutcome, time.Duration, error) {
	if now == nil {
		now = time.Now
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	start := now()
	conn, err := d.DialContext(ctx, network, address)
	elapsed := now().Sub(start)
	if err != nil {
		return ClassifyDialError(err), elapsed, err
	}
	_ = conn.Close()
	return OutcomeConnected, elapsed, nil
}
