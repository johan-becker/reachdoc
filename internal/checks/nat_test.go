package checks

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func addr(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(s)
}

// TestClassifyNAT walks the address space that matters, in both families and
// in the IPv4-in-IPv6 form the operating system hands back on a dual-stack
// socket.
func TestClassifyNAT(t *testing.T) {
	tests := []struct {
		name           string
		egress         string
		wan            string
		public         string
		want           NATSituation
		wantReasonHas  string
		wantInboundOK  bool
		skipInboundChk bool
	}{
		{
			name: "ordinary home router", egress: "192.168.1.50", public: "45.83.12.9",
			want: NATSingle, wantReasonHas: "at least one router is translating", wantInboundOK: true,
		},
		{
			name: "wan address confirms a single nat", egress: "192.168.1.50", wan: "45.83.12.9", public: "45.83.12.9",
			want: NATSingle, wantReasonHas: "exactly the address the internet sees", wantInboundOK: true,
		},
		{
			name: "host holds the public address", egress: "45.83.12.9", public: "45.83.12.9",
			want: NATDirect, wantReasonHas: "nothing is translating", wantInboundOK: true,
		},
		{
			name: "double nat: the wan side is rfc1918", egress: "192.168.1.50", wan: "192.168.100.2", public: "45.83.12.9",
			want: NATDouble, wantReasonHas: "itself a private address", wantInboundOK: true,
		},
		{
			name: "double nat with a 10/8 wan side", egress: "172.16.5.9", wan: "10.64.0.7", public: "45.83.12.9",
			want: NATDouble, wantInboundOK: true,
		},
		{
			name: "double nat: public wan that is not what the internet sees", egress: "192.168.1.50", wan: "45.83.12.9", public: "80.187.4.3",
			want: NATDouble, wantReasonHas: "upstream is translating as well", wantInboundOK: true,
		},
		{
			name: "cgnat on the router wan side", egress: "192.168.1.50", wan: "100.72.4.9", public: "45.83.12.9",
			want: NATCarrier, wantReasonHas: "rfc 6598",
		},
		{
			name: "cgnat at the bottom of the range", egress: "192.168.1.50", wan: "100.64.0.0", public: "45.83.12.9",
			want: NATCarrier,
		},
		{
			name: "cgnat at the top of the range", egress: "192.168.1.50", wan: "100.127.255.255", public: "45.83.12.9",
			want: NATCarrier,
		},
		{
			name: "just outside cgnat below is ordinary public space", egress: "192.168.1.50", wan: "100.63.255.255", public: "100.63.255.255",
			want: NATSingle, wantInboundOK: true,
		},
		{
			name: "just outside cgnat above is ordinary public space", egress: "192.168.1.50", wan: "100.128.0.0", public: "100.128.0.0",
			want: NATSingle, wantInboundOK: true,
		},
		{
			name: "the host itself sits in cgnat space", egress: "100.101.7.3", public: "45.83.12.9",
			want: NATCarrier, wantReasonHas: "this host's own address",
		},
		{
			name: "cgnat visible only in the echoed address", egress: "192.168.1.50", public: "100.88.0.4",
			want: NATCarrier, wantReasonHas: "the internet reports",
		},
		{
			name: "cgnat in ipv4-in-ipv6 form", egress: "::ffff:100.101.7.3", public: "45.83.12.9",
			want: NATCarrier,
		},
		{
			name: "ipv4-in-ipv6 egress equal to the public address is direct", egress: "::ffff:45.83.12.9", public: "45.83.12.9",
			want: NATDirect, wantInboundOK: true,
		},
		{
			name: "ipv6 end to end", egress: "2a02:8071:3d1:1a00::50", public: "2a02:8071:3d1:1a00::50",
			want: NATDirect, wantInboundOK: true,
		},
		{
			name: "ipv6 unique-local behind a translator", egress: "fd12:3456::1", public: "2a02:8071:3d1:1a00::50",
			want: NATSingle, wantReasonHas: "at least one router is translating", wantInboundOK: true,
		},
		{
			name: "no public address at all", egress: "192.168.1.50",
			want: NATUnknown, wantReasonHas: "not known",
		},
		{
			name: "no egress address", public: "45.83.12.9",
			want: NATUnknown, wantReasonHas: "could not be determined",
		},
		{
			name: "nothing at all", want: NATUnknown,
		},
		{
			name: "link-local egress does not fit any arrangement", egress: "169.254.9.9", public: "45.83.12.9",
			want: NATUnknown, wantReasonHas: "link-local",
		},
		{
			name: "a documentation wan address does not fit any arrangement", egress: "192.168.1.50", wan: "192.0.2.7", public: "45.83.12.9",
			want: NATUnknown, wantReasonHas: "documentation",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := ClassifyNAT(NATView{
				Egress: addr(tc.egress),
				WAN:    addr(tc.wan),
				Public: addr(tc.public),
			})
			if got != tc.want {
				t.Fatalf("ClassifyNAT(egress=%q wan=%q public=%q) = %q (%s), want %q",
					tc.egress, tc.wan, tc.public, got, reason, tc.want)
			}
			if reason == "" {
				t.Error("classification came with no reason")
			}
			if tc.wantReasonHas != "" && !strings.Contains(strings.ToLower(reason), tc.wantReasonHas) {
				t.Errorf("reason = %q, want it to mention %q", reason, tc.wantReasonHas)
			}
			if !tc.skipInboundChk && got.InboundPossible() != tc.wantInboundOK {
				t.Errorf("InboundPossible() = %v, want %v", got.InboundPossible(), tc.wantInboundOK)
			}
		})
	}
}

// natEnv wires a host with a private LAN address and the given discovered
// public addresses.
func natEnv(t *testing.T, egress4, egress6, public4, public6 string) *Env {
	t.Helper()
	env := testEnv(t, "http://media.example.com:8096")
	env.Egress = &fake.Egress{V4: addr(egress4), V6: addr(egress6)}
	pub := &fake.PublicIP{}
	if public4 != "" {
		pub.V4 = fake.Public(public4, "https://api.ipify.org")
	} else {
		pub.Err4 = errNoPublicAddress
	}
	if public6 != "" {
		pub.V6 = fake.Public(public6, "https://api6.ipify.org")
	} else {
		pub.Err6 = errNoPublicAddress
	}
	env.PublicIP = pub
	return env
}

func TestNATSingleNATPasses(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "one layer of nat", "port forward")
	if env.State.NATv4 != NATSingle {
		t.Errorf("state NATv4 = %q", env.State.NATv4)
	}
	facts := got.Facts["ipv4"].(map[string]any)
	if facts["situation"] != string(NATSingle) || facts["public"] != "45.83.12.9" || facts["egress_class"] != string(netprobe.ClassPrivate) {
		t.Errorf("ipv4 facts = %v", facts)
	}
}

func TestNATCarrierGradeFailsAndSaysPortForwardingCannotWork(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.WANHint = addr("100.72.4.9")

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusFail)
	// Everything a person needs to stop losing evenings has to be in here.
	wantMentions(t, got,
		"carrier-grade nat",
		"100.64.0.0/10",
		"no port forward",
		"upnp",
		"ipv6",
		"aaaa",
		"tunnel",
		"public ipv4 address",
	)
	if env.State.NATv4 != NATCarrier {
		t.Errorf("state NATv4 = %q", env.State.NATv4)
	}
}

func TestNATCarrierGradeWithWorkingIPv6OnlyWarns(t *testing.T) {
	env := natEnv(t, "100.101.7.3", "2a02:8071:3d1:1a00::50", "45.83.12.9", "2a02:8071:3d1:1a00::50")

	got := runNAT(context.Background(), env)

	// IPv4 is hopeless, but the service is genuinely reachable over IPv6, so
	// stopping the whole diagnosis here would be wrong.
	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "ipv6", "2a02:8071:3d1:1a00::50", "carrier-grade nat")
	if env.State.NATv6 != NATDirect {
		t.Errorf("state NATv6 = %q", env.State.NATv6)
	}
}

func TestNATCarrierGradePointsAtAnExistingGlobalIPv6Address(t *testing.T) {
	env := natEnv(t, "100.101.7.3", "", "45.83.12.9", "")
	env.State.GlobalV6 = []netip.Addr{addr("2a02:8071:3d1:1a00::50")}

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "2a02:8071:3d1:1a00::50", "ipv6 firewall")
}

func TestNATDoubleNATFails(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.WANHint = addr("192.168.100.2")

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "two layers of nat", "bridge", "192.168.100.2")
	if env.State.NATv4 != NATDouble {
		t.Errorf("state NATv4 = %q", env.State.NATv4)
	}
}

func TestNATDirectPasses(t *testing.T) {
	env := natEnv(t, "45.83.12.9", "", "45.83.12.9", "")

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "no nat", "local firewall")
}

func TestNATUnknownAsksForTheWANAddress(t *testing.T) {
	env := natEnv(t, "", "", "", "")

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "--wan-ip", "100.64.")
}

func TestNATUsesTheWANHintForTheMatchingFamilyOnly(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "2a02:8071:3d1:1a00::50", "45.83.12.9", "2a02:8071:3d1:1a00::50")
	// An IPv6 hint must not be mistaken for the IPv4 WAN address.
	env.WANHint = addr("2a02:8071:3d1:1a00::1")

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusPass)
	v4 := got.Facts["ipv4"].(map[string]any)
	if _, ok := v4["wan"]; ok {
		t.Errorf("the IPv6 hint leaked into the IPv4 view: %v", v4)
	}
	v6 := got.Facts["ipv6"].(map[string]any)
	if v6["wan"] != "2a02:8071:3d1:1a00::1" {
		t.Errorf("ipv6 facts = %v", v6)
	}
}

func TestNATSkipsRemoteTargets(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.Target, _ = ParseTarget("80.187.4.3:8096", 0)
	env.Interfaces = lanInterfaces()

	got := runNAT(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	if env.PublicIP.(*fake.PublicIP).Calls4 != 0 {
		t.Error("a skipped NAT check must not go looking for the public address")
	}
}

func TestNATDiscoversThePublicAddressOnlyOnce(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")

	runNAT(context.Background(), env)
	runPublicIP(context.Background(), env)

	pub := env.PublicIP.(*fake.PublicIP)
	if pub.Calls4 != 1 || pub.Calls6 != 1 {
		t.Fatalf("discovery calls = v4:%d v6:%d, want one each", pub.Calls4, pub.Calls6)
	}
}
