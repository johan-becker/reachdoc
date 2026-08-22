package checks

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func lanEnv(t *testing.T, outcomes map[string]netprobe.DialOutcome) *Env {
	t.Helper()
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	env.Dialer = &fake.Dialer{Outcomes: outcomes}
	return env
}

func TestLANReachabilityConnects(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{"192.168.1.50:8096": netprobe.OutcomeConnected})

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "192.168.1.50")
	attempts, ok := got.Facts["attempts"].(map[string]string)
	if !ok || attempts["192.168.1.50"] != string(netprobe.OutcomeConnected) {
		t.Errorf("attempts fact = %v", got.Facts["attempts"])
	}
}

func TestLANReachabilityRefusedIsNotAFirewall(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{"192.168.1.50:8096": netprobe.OutcomeRefused})

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusFail)
	// A refusal is an answer: the distinction from a drop is the whole point.
	wantMentions(t, got, "rst", "no socket bound", "0.0.0.0")
}

func TestLANReachabilityTimeoutLooksLikeADropRule(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{"192.168.1.50:8096": netprobe.OutcomeTimeout})

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "drop", "firewall")
}

// "no route to the host" is not a dropped packet: the attempt never left the
// machine. Reporting it as a firewall DROP contradicts the outcome printed two
// lines above it and stops the rest of the chain for a routing problem.
func TestLANReachabilityUnreachableIsNotAFirewall(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{"192.168.1.50:8096": netprobe.OutcomeUnreachable})

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "no route", "ip route get")
	for _, line := range append(got.Detail, got.Fix...) {
		if strings.Contains(strings.ToLower(line), "drop rule") {
			t.Errorf("unreachable reported as a firewall drop: %q", line)
		}
	}
}

// A dial that failed for some other reason -- a cancelled context, an
// unexpected errno -- is not evidence of anything, least of all of a firewall.
func TestLANReachabilityOtherErrorsOnlyWarn(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{"192.168.1.50:8096": netprobe.OutcomeError})

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	for _, line := range append(got.Detail, got.Fix...) {
		if strings.Contains(strings.ToLower(line), "drop rule") {
			t.Errorf("a failed attempt reported as a firewall drop: %q", line)
		}
	}
}

func TestLANReachabilityTriesEveryAddressAndPassesOnAny(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{
		"[2a02:8071:3d1:1a00::50]:8096": netprobe.OutcomeConnected,
	})
	env.State.LANAddrs = []netip.Addr{
		netip.MustParseAddr("192.168.1.50"),
		netip.MustParseAddr("2a02:8071:3d1:1a00::50"),
	}

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusPass)
	dialer := env.Dialer.(*fake.Dialer)
	want := []string{"tcp4 192.168.1.50:8096", "tcp6 [2a02:8071:3d1:1a00::50]:8096"}
	got2 := dialer.Attempts()
	if len(got2) != len(want) {
		t.Fatalf("attempts = %v, want %v", got2, want)
	}
	for i := range want {
		if got2[i] != want[i] {
			t.Errorf("attempt %d = %q, want %q", i, got2[i], want[i])
		}
	}
}

// Step 4 dials this host's own addresses. Pointed at an IP literal that is not
// this machine, both verdicts it can reach are about the wrong socket: a
// failure blames a service on another machine for a port nothing here serves,
// and a pass green-lights it because something unrelated is listening locally.
func TestLANReachabilitySkipsATargetOnAnotherMachine(t *testing.T) {
	env := testEnv(t, "http://198.51.100.7:9099")
	env.Interfaces = lanInterfaces()
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	env.Dialer = &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{
		"192.168.1.50:9099": netprobe.OutcomeRefused,
	}}

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "198.51.100.7", "somewhere else")
	if attempts := env.Dialer.(*fake.Dialer).Attempts(); len(attempts) != 0 {
		t.Errorf("attempts = %v, want no dial to this host's own addresses", attempts)
	}
}

func TestLANReachabilitySkipsWithoutLANAddress(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Dialer = &fake.Dialer{}

	wantStatus(t, runLANReachability(context.Background(), env), StatusSkip)
}

func TestLANReachabilityWarnsWithoutDialer(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}

	wantStatus(t, runLANReachability(context.Background(), env), StatusWarn)
}

func TestLANReachabilityBracketsIPv6Addresses(t *testing.T) {
	env := lanEnv(t, map[string]netprobe.DialOutcome{
		"[fd7a:115c:a1e0::1701:4a5]:8096": netprobe.OutcomeTimeout,
	})
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::1701:4a5")}

	got := runLANReachability(context.Background(), env)

	wantStatus(t, got, StatusFail)
	// An unbracketed fd7a:...:8096 reads as an address, not as an address and
	// a port, which is exactly the kind of detail that wastes an hour.
	wantMentions(t, got, "[fd7a:115c:a1e0::1701:4a5]:8096")
	if strings.Contains(got.Summary, "4a5:8096") {
		t.Errorf("summary = %q, want the address bracketed", got.Summary)
	}
}
