package checks

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func portMapEnv(t *testing.T, supports []netprobe.PortMapSupport) *Env {
	t.Helper()
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	env.State.Gateways = []netprobe.Gateway{fake.Gateway("192.168.1.1", "enp3s0")}
	env.State.NATv4 = NATSingle
	env.State.PublicV4 = fake.Public("45.83.12.9", "https://api.ipify.org")
	env.PortMapper = &fake.PortMapper{List: supports}
	return env
}

func upnpWith(mapping *netprobe.PortMapping) netprobe.PortMapSupport {
	return netprobe.PortMapSupport{
		Service:       netprobe.PortMapUPnP,
		Available:     true,
		TableReadable: true,
		Router:        "http://192.168.1.1:49000/igddesc.xml",
		ExternalIP:    netip.MustParseAddr("45.83.12.9"),
		Mapping:       mapping,
	}
}

func TestPortMappingReportsAForwardThatPointsHere(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.50:8096", "jellyfin")
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(&m)})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "forwards TCP port 8096", "192.168.1.50")
}

// The mapping exists, and it points at the machine that took over the DHCP
// lease. Everything else in the chain looks perfect and nothing arrives.
func TestPortMappingCatchesAForwardToAnotherMachine(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.77:8096", "jellyfin")
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(&m)})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "192.168.1.77", "not this machine", "dhcp reservation")
}

func TestPortMappingCatchesAForwardToAnotherPort(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.50:8920", "jellyfin")
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(&m)})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "internal port 8920", "--port 8920")
}

func TestPortMappingCatchesADisabledForward(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.50:8096", "jellyfin")
	m.Enabled = false
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(&m)})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "disabled")
}

// The router speaks UPnP, answers, and holds nothing for this port. That is
// the one-click situation the check exists to name.
func TestPortMappingSaysWhenTheRouterHasNoMappingAtAll(t *testing.T) {
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(nil)})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "holds no mapping", "port-forwarding page", "external TCP 8096")
}

func TestPortMappingSaysWhenTheRouterHasTheFeatureSwitchedOff(t *testing.T) {
	env := portMapEnv(t, []netprobe.PortMapSupport{{
		Service:   netprobe.PortMapNATPMP,
		Available: true,
		Refused:   true,
		Router:    "192.168.1.1",
	}})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "switched off", "upnp")
}

// NAT-PMP and PCP can create mappings but cannot list them. Saying "no mapping
// found" on that evidence would be an invention.
func TestPortMappingDoesNotInventAnAbsenceFromNATPMPAlone(t *testing.T) {
	env := portMapEnv(t, []netprobe.PortMapSupport{{
		Service:    netprobe.PortMapNATPMP,
		Available:  true,
		Router:     "192.168.1.1",
		ExternalIP: netip.MustParseAddr("45.83.12.9"),
		Notes:      []string{"NAT-PMP cannot list existing mappings; only UPnP can."},
	}})

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "cannot say whether this port is forwarded")
}

func TestPortMappingWarnsWhenNothingAnswers(t *testing.T) {
	env := portMapEnv(t, nil)
	env.PortMapper = &fake.PortMapper{Err: errors.New("no answer from 192.168.1.1:5351")}

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "no automatic port-mapping protocol", "static one configured by hand")
}

// A router that thinks its own address is a carrier-grade one can forward all
// it likes; nothing on the internet can reach the forward.
func TestPortMappingNoticesACarrierGradeRouterAddress(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.50:8096", "jellyfin")
	sup := upnpWith(&m)
	sup.ExternalIP = netip.MustParseAddr("100.72.4.9")
	env := portMapEnv(t, []netprobe.PortMapSupport{sup})

	got := runPortMapping(context.Background(), env)

	wantMentions(t, got, "100.64.0.0/10", "cannot reach")
}

func TestPortMappingNoticesASecondTranslationUpstream(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.50:8096", "jellyfin")
	sup := upnpWith(&m)
	sup.ExternalIP = netip.MustParseAddr("192.168.100.2")
	env := portMapEnv(t, []netprobe.PortMapSupport{sup})

	got := runPortMapping(context.Background(), env)

	wantMentions(t, got, "192.168.100.2", "translating as well")
}

func TestPortMappingSkipsWhenThereIsNoNAT(t *testing.T) {
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(nil)})
	env.State.NATv4 = NATDirect

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "no router forwarding anything")
}

func TestPortMappingSkipsForAnotherMachine(t *testing.T) {
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(nil)})
	env.Target.Host = "203.0.113.7"
	env.Target.IP = netip.MustParseAddr("203.0.113.7")
	env.Interfaces = lanInterfaces()

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusSkip)
}

func TestPortMappingAsksAboutTheTargetPort(t *testing.T) {
	mapper := &fake.PortMapper{List: []netprobe.PortMapSupport{upnpWith(nil)}}
	env := portMapEnv(t, nil)
	env.PortMapper = mapper

	runPortMapping(context.Background(), env)

	if len(mapper.Ports) != 1 || mapper.Ports[0] != 8096 {
		t.Errorf("the mapper was asked about %v, want [8096]", mapper.Ports)
	}
}

// The IPv6 advice belongs here too: a line with working IPv6 needs no forward
// at all, only a firewall rule.
func TestPortMappingOffersTheIPv6RouteOut(t *testing.T) {
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(nil)})
	env.State.GlobalV6 = []netip.Addr{netip.MustParseAddr("2a02:8071:3d1:1a00::50")}

	got := runPortMapping(context.Background(), env)

	wantMentions(t, got, "ipv6 needs no forward", "2a02:8071:3d1:1a00::50")
}

// Without this host's own addresses there is nothing to compare a mapping
// with, and "that is not this machine" would be an invention.
func TestPortMappingDoesNotJudgeAMappingWithNothingToCompareItTo(t *testing.T) {
	m := fake.Mapping(8096, "192.168.1.77:8096", "jellyfin")
	env := portMapEnv(t, []netprobe.PortMapSupport{upnpWith(&m)})
	env.State.LANAddrs = nil

	got := runPortMapping(context.Background(), env)

	wantStatus(t, got, StatusPass)
	if strings.Contains(strings.ToLower(got.Summary), "not this machine") {
		t.Errorf("summary = %q, want no verdict about a host whose addresses are unknown", got.Summary)
	}
}

// Every gateway gets probed with two UDP protocols before UPnP's SSDP search
// and HTTP conversation, and one fixed budget for all of them cut the last one
// off on a host with two default routes.
func TestPortMappingBudgetGrowsWithTheGateways(t *testing.T) {
	env := portMapEnv(t, nil)
	env.Timeout = 5 * time.Second

	one := portMapBudget(env)
	if one != 15*time.Second {
		t.Errorf("budget with one gateway = %s, want 15s: two timeouts for UPnP and one for the gateway", one)
	}

	env.State.Gateways = append(env.State.Gateways, fake.Gateway("192.168.2.1", "enp4s0"))
	if two := portMapBudget(env); two != one+5*time.Second {
		t.Errorf("budget with two gateways = %s, want %s", two, one+5*time.Second)
	}

	// PCP over IPv6 is a firewall question the IPv6 steps answer, so an IPv6
	// gateway is never probed and must not be paid for.
	env.State.Gateways = append(env.State.Gateways, fake.Gateway("fe80::1", "enp3s0"))
	if three := portMapBudget(env); three != one+5*time.Second {
		t.Errorf("budget = %s, want an IPv6 gateway to add nothing", three)
	}
}
