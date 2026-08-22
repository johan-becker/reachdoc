package checks

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

// dnsEnv wires a host whose public address is 45.83.12.9 and a resolver
// answering for media.example.com.
func dnsEnv(t *testing.T, resolver *fake.Resolver) *Env {
	t.Helper()
	env := natEnv(t, "192.168.1.50", "", "45.83.12.9", "")
	env.Resolver = resolver
	// The NAT step is what fills the public address in.
	runNAT(context.Background(), env)
	return env
}

func TestDNSMatchingRecordPasses(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{
		Label: "system",
		A:     map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "45.83.12.9")},
	})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "45.83.12.9", "5 minute(s)")
	if got.Facts["matches_public_ipv4"] != true {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestDNSStaleRecordFails(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{
		A: map[string][]netprobe.IPRecord{"media.example.com": fake.Records(86400, "80.187.4.3")},
	})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got,
		"stale",
		"80.187.4.3",
		"45.83.12.9",
		"1 day(s)",
		"lower the ttl to 300",
		"dynamic-dns",
	)
	if got.Facts["matches_public_ipv4"] != false {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestDNSPrivateAddressOnAPublicNameWarns(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{
		A: map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "192.168.1.50")},
	})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "192.168.1.50", "not routed on the internet", "dig +short @1.1.1.1")
}

func TestDNSNXDomainFails(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{NXDomain: map[string]bool{"media.example.com": true}})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "does not exist", "nxdomain", "dig +short")
	if got.Err == "" {
		t.Error("the resolver error must be carried through")
	}
}

func TestDNSNameWithoutAddressRecordsFails(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{A: map[string][]netprobe.IPRecord{}})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "no a or aaaa record", "45.83.12.9")
}

func TestDNSStaleAAAAOnlyWarns(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "2a02:8071:3d1:1a00::50", "45.83.12.9", "2a02:8071:3d1:1a00::50")
	env.Resolver = &fake.Resolver{
		A:    map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "45.83.12.9")},
		AAAA: map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "2a02:8071:3d1:1a00::99")},
	}
	runNAT(context.Background(), env)

	got := runDNS(context.Background(), env)

	// IPv4 still works, so this cannot be a hard failure, but an AAAA record
	// pointing nowhere is worse than none at all and must be said.
	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "2a02:8071:3d1:1a00::99", "prefix", "worse than none at all")
}

func TestDNSReportsTheCNAMEChain(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{
		A: map[string][]netprobe.IPRecord{"media.example.com": fake.Records(60, "45.83.12.9")},
		CNAME: map[string][]netprobe.CNAMERecord{"media.example.com": {
			{Name: "media.example.com", Target: "home.dyn.example.net", TTL: 900},
		}},
	})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "alias for home.dyn.example.net", "ttl 15 minute(s)")
	if chain, ok := got.Facts["cname_chain"].([]string); !ok || len(chain) != 1 {
		t.Errorf("cname_chain fact = %v", got.Facts["cname_chain"])
	}
}

func TestDNSLongCNAMEChainIsCalledOut(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{
		A: map[string][]netprobe.IPRecord{"media.example.com": fake.Records(60, "45.83.12.9")},
		CNAME: map[string][]netprobe.CNAMERecord{"media.example.com": {
			{Name: "media.example.com", Target: "a.example.net", TTL: 60},
			{Name: "a.example.net", Target: "b.example.net", TTL: 60},
			{Name: "b.example.net", Target: "c.example.net", TTL: 60},
			{Name: "c.example.net", Target: "d.example.net", TTL: 60},
		}},
	})

	got := runDNS(context.Background(), env)

	wantMentions(t, got, "4 links")
}

func TestDNSSplitHorizonWarns(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "", "")
	env.Resolver = &fake.Resolver{
		Label: "system",
		A:     map[string][]netprobe.IPRecord{"media.example.com": fake.Records(60, "192.168.1.50")},
	}
	env.CompareResolver = &fake.Resolver{
		Label: "1.1.1.1:53",
		A:     map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "45.83.12.9")},
	}
	runNAT(context.Background(), env)

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "split-horizon", "192.168.1.50", "45.83.12.9", "mobile data")
	if got.Facts["compare_resolver"] != "1.1.1.1:53" {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestDNSNameOnlyExistsInsideTheNetworkFails(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "", "")
	env.Resolver = &fake.Resolver{
		Label: "system",
		A:     map[string][]netprobe.IPRecord{"media.example.com": fake.Records(60, "192.168.1.50")},
	}
	env.CompareResolver = &fake.Resolver{
		Label:    "1.1.1.1:53",
		NXDomain: map[string]bool{"media.example.com": true},
	}
	runNAT(context.Background(), env)

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "only inside this network", "public zone", "pi-hole")
}

func TestDNSAgreeingResolversPass(t *testing.T) {
	env := natEnv(t, "192.168.1.50", "", "", "")
	answers := map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "45.83.12.9")}
	env.Resolver = &fake.Resolver{Label: "system", A: answers}
	env.CompareResolver = &fake.Resolver{Label: "1.1.1.1:53", A: answers}
	runNAT(context.Background(), env)

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusPass)
}

func TestDNSSkipsIPTargets(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{})
	env.Target, _ = ParseTarget("45.83.12.9:8096", 0)

	wantStatus(t, runDNS(context.Background(), env), StatusSkip)
}

func TestDNSWithoutResolverWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")

	wantStatus(t, runDNS(context.Background(), env), StatusWarn)
}

func TestDNSResolverErrorIsReported(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{Err: errors.New("connection refused")})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "could not be resolved", "connection refused")
}

func TestDNSUnknownTTLAsksForADirectResolver(t *testing.T) {
	env := dnsEnv(t, &fake.Resolver{
		A: map[string][]netprobe.IPRecord{"media.example.com": fake.Records(netprobe.TTLUnknown, "45.83.12.9")},
	})

	got := runDNS(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "--resolver=1.1.1.1:53")
	if _, ok := got.Facts["ttl"]; ok {
		t.Errorf("an unknown TTL must not be reported as a number: %v", got.Facts)
	}
}

func TestHumanTTL(t *testing.T) {
	tests := map[int]string{
		-1:    "unknown",
		45:    "45 second(s)",
		300:   "5 minute(s)",
		3600:  "1 hour(s)",
		86400: "1 day(s)",
		90:    "90 second(s)",
	}
	for ttl, want := range tests {
		if got := humanTTL(ttl); got != want {
			t.Errorf("humanTTL(%d) = %q, want %q", ttl, got, want)
		}
	}
}

func TestNotFoundRecognisesResolverErrors(t *testing.T) {
	if !notFound(&net.DNSError{IsNotFound: true}) {
		t.Error("a not-found DNS error was not recognised")
	}
	if notFound(&net.DNSError{Err: "SERVFAIL"}) {
		t.Error("SERVFAIL must not be treated as a missing name")
	}
	if notFound(errors.New("boom")) || notFound(nil) {
		t.Error("only DNS not-found errors count")
	}
}
