package checks

import (
	"context"
	"net/netip"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func dualStackEnv(t *testing.T) *Env {
	t.Helper()
	env := testEnv(t, "https://media.example.com")
	env.State.Gateways = []netprobe.Gateway{fake.Gateway("192.168.1.1", "enp3s0")}
	return env
}

func TestDualStackAAAAWithoutIPv6OnTheHostFails(t *testing.T) {
	env := dualStackEnv(t)
	env.State.DNSA = fake.Records(300, "45.83.12.9")
	env.State.DNSAAAA = fake.Records(300, "2a02:8071:3d1:1a00::50")

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusFail)
	// The point of the message is why nobody noticed for months.
	wantMentions(t, got, "tries the aaaa record first", "timeout", "ipv4-only network", "remove the aaaa record")
}

func TestDualStackAAAAWithoutAnIPv6RouteWarns(t *testing.T) {
	env := dualStackEnv(t)
	env.State.DNSA = fake.Records(300, "45.83.12.9")
	env.State.DNSAAAA = fake.Records(300, "2a02:8071:3d1:1a00::50")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "no ipv6 default route", "ip -6 route show default")
	if got.Facts["ipv6_default_route"] != false {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestDualStackAAAAWithoutPublicIPv6Warns(t *testing.T) {
	env := dualStackEnv(t)
	env.State.Gateways = append(env.State.Gateways, fake.Gateway("fe80::1", "enp3s0"))
	env.State.DNSA = fake.Records(300, "45.83.12.9")
	env.State.DNSAAAA = fake.Records(300, "2a02:8071:3d1:1a00::50")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "could not confirm", "curl -6")
}

func TestDualStackHealthyDualStackPasses(t *testing.T) {
	env := dualStackEnv(t)
	env.State.Gateways = append(env.State.Gateways, fake.Gateway("fe80::1", "enp3s0"))
	env.State.DNSA = fake.Records(300, "45.83.12.9")
	env.State.DNSAAAA = fake.Records(300, "2a02:8071:3d1:1a00::50")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}
	env.State.PublicV6 = fake.Public("2a02:8071:3d1:1a00::50", "https://api6.ipify.org")

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "dual stack")
}

func TestDualStackIPv6OnlyWarns(t *testing.T) {
	env := dualStackEnv(t)
	env.State.Gateways = append(env.State.Gateways, fake.Gateway("fe80::1", "enp3s0"))
	env.State.DNSAAAA = fake.Records(300, "2a02:8071:3d1:1a00::50")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}
	env.State.PublicV6 = fake.Public("2a02:8071:3d1:1a00::50", "https://api6.ipify.org")

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "ipv6 only", "no a record", "mobile networks")
}

func TestDualStackCGNATWithUnusedIPv6IsTheWayOut(t *testing.T) {
	env := dualStackEnv(t)
	env.State.DNSA = fake.Records(300, "45.83.12.9")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}
	env.State.NATv4 = NATCarrier

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "way out of carrier-grade nat", "no port forwarding", "ipv6 firewall", "2a02:8071:3d1:1a00::50")
}

func TestDualStackUnusedIPv6WithWorkingIPv4Passes(t *testing.T) {
	env := dualStackEnv(t)
	env.State.DNSA = fake.Records(300, "45.83.12.9")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}
	env.State.NATv4 = NATSingle

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "nothing is broken without it")
}

func TestDualStackIPv4OnlyPasses(t *testing.T) {
	env := dualStackEnv(t)
	env.State.DNSA = fake.Records(300, "45.83.12.9")

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "ipv4-only", "consistent")
}

func TestDualStackIPv6TargetFromAnIPv4OnlyHostFails(t *testing.T) {
	env := dualStackEnv(t)
	env.Target, _ = ParseTarget("https://[2a02:8071:3d1:1a00::50]", 0)

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "no globally routable ipv6", "diagnose from a host that has ipv6")
}

func TestHasIPv6Gateway(t *testing.T) {
	tests := []struct {
		name string
		gws  []netprobe.Gateway
		want bool
	}{
		{"none", nil, false},
		{"ipv4 only", []netprobe.Gateway{fake.Gateway("192.168.1.1", "eth0")}, false},
		{"ipv6 present", []netprobe.Gateway{fake.Gateway("192.168.1.1", "eth0"), fake.Gateway("fe80::1", "eth0")}, true},
		{"ipv4-mapped does not count", []netprobe.Gateway{fake.Gateway("::ffff:192.168.1.1", "eth0")}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasIPv6Gateway(tc.gws); got != tc.want {
				t.Errorf("hasIPv6Gateway(%v) = %v, want %v", tc.gws, got, tc.want)
			}
		})
	}
}

// The dual-stack advice -- publish an AAAA record, remove an AAAA record -- is
// all about the host reachdoc runs on. For a target on another machine it
// would name someone else's host, so the step does not apply.
func TestDualStackSkipsATargetOnAnotherMachine(t *testing.T) {
	env := testEnv(t, "http://198.51.100.7:8096")
	env.Interfaces = lanInterfaces()
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}

	got := runDualStack(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "198.51.100.7", "somewhere else")
}
