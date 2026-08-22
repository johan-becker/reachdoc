package checks

import (
	"context"
	"net/netip"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func TestPublicIPDualStack(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "2a02:8071:3d1:1a00::50", "45.83.12.9", "2a02:8071:3d1:1a00::50")

	got := runPublicIP(context.Background(), env)

	wantStatus(t, got, StatusPass)
	if got.Facts["ipv4"] != "45.83.12.9" || got.Facts["ipv6"] != "2a02:8071:3d1:1a00::50" {
		t.Errorf("facts = %v", got.Facts)
	}
	if got.Facts["ipv4_source"] != "https://api.ipify.org" {
		t.Errorf("the endpoint that answered must be reported: %v", got.Facts)
	}
}

func TestPublicIPv4OnlyPassesWithANote(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")

	got := runPublicIP(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "ipv4-only", "carrier-grade nat")
}

func TestPublicIPv6OnlyWarns(t *testing.T) {
	env := natEnv(t, "", "2a02:8071:3d1:1a00::50", "", "2a02:8071:3d1:1a00::50")

	got := runPublicIP(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "ipv4-only network", "relay")
}

func TestPublicIPNoAddressAtAllFails(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "", "")

	got := runPublicIP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "no working internet connection", "--public-ip")
	if got.Err == "" {
		t.Error("the discovery error must be carried through")
	}
}

func TestPublicIPSkipsRemoteTargets(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.Target, _ = ParseTarget("80.187.4.3:8096", 0)
	env.Interfaces = lanInterfaces()

	wantStatus(t, runPublicIP(context.Background(), env), StatusSkip)
}

func TestExternalProbeIsOffByDefault(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.ExternalProber = &fake.ExternalProber{Result: netprobe.ExternalProbe{Open: true}}

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	// The README promises this, so the tool must promise it too.
	wantMentions(t, got, "--external", "public address and the port number")
	if env.ExternalProber.(*fake.ExternalProber).Calls != 0 {
		t.Fatal("nothing may be sent anywhere without --external")
	}
}

func TestExternalProbeOpenPortPasses(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.External = true
	env.ExternalProber = &fake.ExternalProber{Result: netprobe.ExternalProbe{
		Open: true, Endpoint: "https://probe.example/?host=45.83.12.9&port=8096", Detail: "SYN-ACK in 38ms",
	}}
	runNAT(context.Background(), env)

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "45.83.12.9:8096", "syn-ack")
	if got.Facts["open"] != true {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestExternalProbeClosedPortExplainsPortForwarding(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.External = true
	env.State.LANAddrs = []netip.Addr{addr("192.168.1.50")}
	env.ExternalProber = &fake.ExternalProber{Result: netprobe.ExternalProbe{Open: false, Detail: "timed out"}}
	runNAT(context.Background(), env)

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "port forward", "192.168.1.50:8096", "dhcp", "ipv6")
}

func TestExternalProbeClosedPortRecallsCGNAT(t *testing.T) {
	env := natEnv(t, "100.101.7.3", "", "45.83.12.9", "")
	env.External = true
	env.ExternalProber = &fake.ExternalProber{Result: netprobe.ExternalProbe{Open: false}}
	runNAT(context.Background(), env)

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "carrier-grade nat")
}

func TestExternalProbeMentionsISPPortBlockingOnWellKnownPorts(t *testing.T) {
	env := testEnv(t, "https://media.example.com")
	env.Egress = &fake.Egress{V4: addr("192.168.1.50")}
	env.PublicIP = &fake.PublicIP{V4: fake.Public("45.83.12.9", "https://api.ipify.org"), Err6: errNoPublicAddress}
	env.External = true
	env.ExternalProber = &fake.ExternalProber{Result: netprobe.ExternalProbe{Open: false}}
	runNAT(context.Background(), env)

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "block inbound port 443", "8443")
}

func TestExternalProbeWithoutEndpointWarns(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.External = true

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "--external-prober", "open or closed")
}

func TestExternalProbeErrorOnlyWarns(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.External = true
	env.ExternalProber = &fake.ExternalProber{Err: errNoPublicAddress}
	runNAT(context.Background(), env)

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	if got.Err == "" {
		t.Error("the prober error must be carried through")
	}
}

func TestExternalProbeUsesTheTargetNameForRemoteHosts(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.Target, _ = ParseTarget("80.187.4.3:8096", 0)
	env.Interfaces = lanInterfaces()
	env.External = true
	env.ExternalProber = &fake.ExternalProber{Result: netprobe.ExternalProbe{Open: true}}

	got := runExternal(context.Background(), env)

	wantStatus(t, got, StatusPass)
	if got.Facts["host"] != "80.187.4.3" {
		t.Errorf("host fact = %v, want the target rather than this machine", got.Facts["host"])
	}
}

// Tailscale is near-universal among self-hosters, and interfaces.go keeps the
// tailnet address in LANAddrs alongside the RFC 1918 one, sorted numerically:
// 100.84.4.105 sorts before 192.168.1.25 and used to be the address every fix
// line offered as the port-forward target. No router can deliver to it.
func TestInternalTargetNeverOffersATailnetAddress(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{
		netip.MustParseAddr("100.84.4.105"),
		netip.MustParseAddr("192.168.1.25"),
		netip.MustParseAddr("fd00::5"),
	}

	if got := internalTarget(env); got != "192.168.1.25" {
		t.Errorf("internalTarget = %q, want the RFC 1918 address rather than the tailnet one", got)
	}
}

// A unique-local IPv6 address is a LAN address too, and is a better answer
// than carrier-grade space when there is no IPv4 private address at all.
func TestInternalTargetFallsBackToAUniqueLocalAddress(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{
		netip.MustParseAddr("100.84.4.105"),
		netip.MustParseAddr("fd00::5"),
	}

	if got := internalTarget(env); got != "fd00::5" {
		t.Errorf("internalTarget = %q, want the unique-local address", got)
	}
}

// A host holding a public address directly is behind no NAT, and its own
// address is the one to name.
func TestInternalTargetNamesAPublicAddressOverCarrierSpace(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{
		netip.MustParseAddr("100.84.4.105"),
		netip.MustParseAddr("203.0.113.10"),
	}

	if got := internalTarget(env); got != "203.0.113.10" {
		t.Errorf("internalTarget = %q, want the public address", got)
	}
}

// With nothing but carrier-grade space there is no better answer, and saying
// nothing at all would be worse than saying the only address there is.
func TestInternalTargetStillNamesSomething(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("100.84.4.105")}
	if got := internalTarget(env); got != "100.84.4.105" {
		t.Errorf("internalTarget = %q", got)
	}

	env.State.LANAddrs = nil
	if got := internalTarget(env); got != "this host's LAN address" {
		t.Errorf("internalTarget with no addresses = %q", got)
	}
}
