package checks

import (
	"context"
	"errors"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func TestDefaultGatewayReachable(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Gateways = &fake.Gateways{List: []netprobe.Gateway{fake.Gateway("192.168.1.1", "enp3s0")}}
	env.Dialer = &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{
		"192.168.1.1:80": netprobe.OutcomeRefused, // a refusal still proves it is there
	}}

	got := runDefaultGateway(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "192.168.1.1")
	if len(env.State.Gateways) != 1 {
		t.Errorf("state gateways = %v", env.State.Gateways)
	}
	// It must stop probing as soon as the router answers.
	if attempts := env.Dialer.(*fake.Dialer).Attempts(); len(attempts) != 1 {
		t.Errorf("attempts = %v, want to stop after the first answer", attempts)
	}
}

func TestDefaultGatewaySilentRouterOnlyWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Gateways = &fake.Gateways{List: []netprobe.Gateway{fake.Gateway("10.0.0.1", "eth0")}}
	env.Dialer = &fake.Dialer{Default: netprobe.OutcomeTimeout}

	got := runDefaultGateway(context.Background(), env)

	// Home routers routinely drop traffic aimed at themselves, so silence is
	// not evidence of a broken route.
	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "not conclusive", "10.0.0.1")
	if attempts := env.Dialer.(*fake.Dialer).Attempts(); len(attempts) != len(gatewayProbePorts) {
		t.Errorf("attempts = %v, want one per probe port", attempts)
	}
}

func TestDefaultGatewayMissingRouteFails(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Gateways = &fake.Gateways{}

	got := runDefaultGateway(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "no default route", "ip route show default")
}

func TestDefaultGatewayUnsupportedPlatformWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Gateways = &fake.Gateways{Err: netprobe.ErrNotSupported}

	got := runDefaultGateway(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "cannot be read on this platform")
}

func TestDefaultGatewayReadErrorWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Gateways = &fake.Gateways{Err: errors.New("no permission")}

	got := runDefaultGateway(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	if got.Err != "no permission" {
		t.Errorf("err = %q", got.Err)
	}
}

func TestJoinStrings(t *testing.T) {
	tests := []struct {
		in   []string
		want string
	}{
		{nil, "(none)"},
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a and b"},
		{[]string{"a", "b", "c"}, "a, b and c"},
	}
	for _, tc := range tests {
		if got := joinStrings(tc.in); got != tc.want {
			t.Errorf("joinStrings(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
