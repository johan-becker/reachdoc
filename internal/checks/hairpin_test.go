package checks

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func hairpinEnv(t *testing.T, outcome netprobe.DialOutcome) *Env {
	t.Helper()
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	env.State.NATv4 = NATSingle
	env.State.PublicV4 = fake.Public("45.83.12.9", "https://api.ipify.org")
	env.Dialer = &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{"45.83.12.9:8096": outcome}}
	return env
}

func TestHairpinPassesWhenTheRouterTurnsThePacketAround(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeConnected)

	got := runHairpin(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "hairpins", "45.83.12.9:8096")
}

// Without an outside opinion the two causes are indistinguishable from here,
// and the check has to say so rather than pick one.
func TestHairpinWithoutAnOutsideOpinionRefusesToGuess(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeTimeout)

	got := runHairpin(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "missing port forward", "does not hairpin", "mobile data", "opposite fixes")
}

// The external prober reached the port, so the forward is right and the only
// broken thing is the turn-around inside the router. This is the case where
// people rebuild a working port forward for an hour.
func TestHairpinIsNamedOutrightWhenTheOutsideCanConnect(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeTimeout)
	env.State.ExternalPort = netprobe.Yes

	got := runHairpin(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "does not hairpin", "do not change the port forward", "split-horizon")
}

func TestHairpinNeverFails(t *testing.T) {
	for _, outcome := range []netprobe.DialOutcome{
		netprobe.OutcomeRefused, netprobe.OutcomeTimeout, netprobe.OutcomeUnreachable, netprobe.OutcomeError,
	} {
		t.Run(string(outcome), func(t *testing.T) {
			got := runHairpin(context.Background(), hairpinEnv(t, outcome))
			if got.Status == StatusFail {
				t.Errorf("a missing hairpin stops nobody on the internet, so it must not fail the chain: %s", got.Summary)
			}
		})
	}
}

func TestHairpinSkipsWhereTheQuestionMakesNoSense(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*Env)
		want  string
	}{
		{
			name:  "no NAT at all",
			setup: func(env *Env) { env.State.NATv4 = NATDirect },
			want:  "no router to hairpin through",
		},
		{
			name:  "carrier-grade NAT",
			setup: func(env *Env) { env.State.NATv4 = NATCarrier },
			want:  "belongs to the carrier",
		},
		{
			name:  "an unclassified situation",
			setup: func(env *Env) { env.State.NATv4 = NATUnknown },
			want:  "could not be interpreted",
		},
		{
			name:  "no public address",
			setup: func(env *Env) { env.State.PublicV4 = netprobe.PublicAddr{} },
			want:  "nothing to connect back to",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := hairpinEnv(t, netprobe.OutcomeTimeout)
			tc.setup(env)

			got := runHairpin(context.Background(), env)

			wantStatus(t, got, StatusSkip)
			wantMentions(t, got, tc.want)
		})
	}
}

func TestHairpinSkipsForAnotherMachine(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeTimeout)
	env.Target.Host = "203.0.113.7"
	env.Target.IP = netip.MustParseAddr("203.0.113.7")
	env.Interfaces = lanInterfaces()

	got := runHairpin(context.Background(), env)

	wantStatus(t, got, StatusSkip)
}

// The connection has to go to the public address; probing the LAN address
// again would pass on every router in the world and prove nothing.
func TestHairpinDialsThePublicAddress(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeConnected)
	dialer := env.Dialer.(*fake.Dialer)

	runHairpin(context.Background(), env)

	attempts := dialer.Attempts()
	if len(attempts) != 1 || attempts[0] != "tcp4 45.83.12.9:8096" {
		t.Errorf("dial attempts = %v, want one to tcp4 45.83.12.9:8096", attempts)
	}
}

// The same report says four steps later that "the target is the address
// 192.168.1.25, so no name has to resolve". Telling the reader to point that
// address at another address in the router's DNS is the report contradicting
// itself, and there is nothing there to point.
func TestHairpinDoesNotAdviseSplitHorizonForAnAddressLiteral(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeTimeout)
	env.Target = testEnv(t, "tcp://192.168.1.50:8096").Target
	env.State.ExternalPort = netprobe.Yes

	got := runHairpin(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	for _, fix := range got.Fix {
		if strings.Contains(strings.ToLower(fix), "split-horizon") || strings.Contains(fix, "in the router's DNS") {
			t.Errorf("an address literal was given a DNS answer to publish: %q", fix)
		}
	}
	wantMentions(t, got, "connect to 192.168.1.50:8096 directly")
}

// A name is the case the advice was written for, and it has to survive.
func TestHairpinStillAdvisesSplitHorizonForAName(t *testing.T) {
	env := hairpinEnv(t, netprobe.OutcomeTimeout)
	env.State.ExternalPort = netprobe.Yes

	got := runHairpin(context.Background(), env)

	wantMentions(t, got, "split-horizon", "point media.example.com at 192.168.1.50")
}
