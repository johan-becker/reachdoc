package checks

import (
	"context"
	"errors"
	"strings"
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

// The IPv6 default route on an ordinary host is "default via fe80::1 dev
// eth0". Dialling fe80::1 without the zone cannot work -- the kernel has no
// interface to send it out of -- so the router has to be probed through the
// interface the route names.
func TestDefaultGatewayProbesLinkLocalThroughItsInterface(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Gateways = &fake.Gateways{List: []netprobe.Gateway{fake.Gateway("fe80::1", "enp3s0")}}
	env.Dialer = &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{
		"[fe80::1%enp3s0]:80": netprobe.OutcomeRefused,
	}}

	got := runDefaultGateway(context.Background(), env)

	wantStatus(t, got, StatusPass)
	attempts := env.Dialer.(*fake.Dialer).Attempts()
	if len(attempts) != 1 || attempts[0] != "tcp6 [fe80::1%enp3s0]:80" {
		t.Errorf("attempts = %v, want the zone carried into the dial", attempts)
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

func TestDefaultGatewayNamesLinkLocalRoutersByInterface(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	// A host with tunnels really does have several default routes whose
	// gateway is written fe80::; only the interface tells them apart.
	env.Gateways = &fake.Gateways{List: []netprobe.Gateway{
		fake.Gateway("192.168.1.1", "en0"),
		fake.Gateway("fe80::", "utun0"),
		fake.Gateway("fe80::", "utun1"),
	}}
	env.Dialer = &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{
		"192.168.1.1:80": netprobe.OutcomeConnected,
	}}

	got := runDefaultGateway(context.Background(), env)

	wantStatus(t, got, StatusPass)
	// Only the router that answered is named, and the silent tunnels are
	// explained rather than counted as reachable.
	if !strings.Contains(got.Summary, "192.168.1.1") || strings.Contains(got.Summary, "fe80::") {
		t.Errorf("summary = %q, want only the router that answered", got.Summary)
	}
	wantMentions(t, got, "fe80::%utun0", "fe80::%utun1", "3 default routes", "tunnel interfaces")

	names, ok := got.Facts["gateways"].([]string)
	if !ok || len(names) != 3 || names[1] != "fe80::%utun0" || names[2] != "fe80::%utun1" {
		t.Errorf("gateways fact = %v", got.Facts["gateways"])
	}
}

func TestGatewayName(t *testing.T) {
	tests := []struct {
		name string
		gw   netprobe.Gateway
		want string
	}{
		{"ipv4", fake.Gateway("192.168.1.1", "en0"), "192.168.1.1"},
		{"link-local ipv6 keeps its zone", fake.Gateway("fe80::1", "utun3"), "fe80::1%utun3"},
		{"link-local without an interface", fake.Gateway("fe80::1", ""), "fe80::1"},
		{"global ipv6 needs no zone", fake.Gateway("2a02:8071:3d1:1a00::1", "en0"), "2a02:8071:3d1:1a00::1"},
		{"unique-local needs no zone", fake.Gateway("fd7a:115c:a1e0::", "utun4"), "fd7a:115c:a1e0::"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := GatewayName(tc.gw); got != tc.want {
				t.Errorf("GatewayName(%v) = %q, want %q", tc.gw, got, tc.want)
			}
		})
	}
}
