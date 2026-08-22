package checks

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func proxiedEnv(t *testing.T, a, aaaa []netprobe.IPRecord) *Env {
	t.Helper()
	env := testEnv(t, "https://media.example.com")
	env.State.DNSA = a
	env.State.DNSAAAA = aaaa
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	env.State.PublicV4 = fake.Public("45.83.12.9", "https://api.ipify.org")
	return env
}

func TestProxiedNamePassesWhenTheRecordIsYourOwnAddress(t *testing.T) {
	got := runProxiedName(context.Background(), proxiedEnv(t, fake.Records(300, "45.83.12.9"), nil))

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "belong to this line")
	if got.Facts["proxied_ipv4"] != false {
		t.Errorf("proxied_ipv4 fact = %v, want false", got.Facts["proxied_ipv4"])
	}
}

// The orange cloud. Everything after this step is about Cloudflare rather than
// about the user's machine, and the check has to say so before the reader
// draws the wrong conclusion from a passing TLS step.
func TestProxiedNameNamesCloudflare(t *testing.T) {
	env := proxiedEnv(t, fake.Records(300, "104.21.5.7", "172.67.128.1"), nil)

	got := runProxiedName(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got,
		"cloudflare",
		"port probe against 104.21.5.7 is meaningless",
		"the certificate below is the proxy's",
		"orange cloud",
		"522",
		"reachdoc --port 443 45.83.12.9",
	)
	if got.Facts["provider"] != "Cloudflare" {
		t.Errorf("provider fact = %v", got.Facts["provider"])
	}
	if env.State.Proxy != "Cloudflare" {
		t.Errorf("state proxy = %q, want Cloudflare so later steps can read it", env.State.Proxy)
	}
}

func TestProxiedNameNamesTheOtherProviders(t *testing.T) {
	tests := map[string]string{
		"151.101.1.140": "Fastly",
		"143.204.0.1":   "Amazon CloudFront",
		"35.190.0.1":    "Google Cloud load balancing",
		"23.32.0.1":     "Akamai",
	}
	for addr, want := range tests {
		t.Run(want, func(t *testing.T) {
			got := runProxiedName(context.Background(), proxiedEnv(t, fake.Records(300, addr), nil))

			wantStatus(t, got, StatusWarn)
			wantMentions(t, got, want)
		})
	}
}

// Half a name behind a proxy is the hardest outage to reproduce, because which
// path a visitor takes depends on their own network.
func TestProxiedNameCatchesOneFamilyOnly(t *testing.T) {
	env := proxiedEnv(t,
		fake.Records(300, "104.21.5.7"),
		fake.Records(300, "2a02:8071:3d1:1a00::50"))

	got := runProxiedName(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "only the a record", "aaaa record points somewhere else", "either proxy both families or neither")
}

// One address of several matching is far more likely to be a coincidence in
// the table than a proxied name, and calling it one would rewrite the report.
func TestProxiedNameNeedsEveryAddressToMatch(t *testing.T) {
	got := runProxiedName(context.Background(), proxiedEnv(t, fake.Records(300, "104.21.5.7", "45.83.12.9"), nil))

	wantStatus(t, got, StatusPass)
}

func TestProxiedNameSkipsAnAddressLiteral(t *testing.T) {
	env := proxiedEnv(t, fake.Records(300, "104.21.5.7"), nil)
	env.Target.Host = "104.21.5.7"
	env.Target.IP = netip.MustParseAddr("104.21.5.7")

	got := runProxiedName(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "an address rather than a name")
}

func TestProxiedNameSkipsWhenNothingResolved(t *testing.T) {
	got := runProxiedName(context.Background(), proxiedEnv(t, nil, nil))

	wantStatus(t, got, StatusSkip)
}

func TestProxiedNameHonoursAUserSuppliedTable(t *testing.T) {
	env := proxiedEnv(t, fake.Records(300, "198.51.100.4"), nil)
	env.ProxyRanges = &netprobe.ProxyTable{Providers: []netprobe.ProxyProvider{{
		Name:     "the VPS in Frankfurt",
		Note:     "It is my own front end, so the origin firewall only lets it in.",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}}}

	got := runProxiedName(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "the vps in frankfurt", "origin firewall only lets it in")
}

// The DNS step must not call a proxied record stale. It points away from this
// line's address on purpose, and "change the A record" would be exactly wrong.
func TestDNSDoesNotCallAProxiedRecordStale(t *testing.T) {
	env := testEnv(t, "https://media.example.com")
	env.State.PublicV4 = fake.Public("45.83.12.9", "https://api.ipify.org")
	env.Resolver = &fake.Resolver{
		Label: "system",
		A:     map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "104.21.5.7")},
	}

	got := runDNS(context.Background(), env)

	if got.Status == StatusFail {
		t.Fatalf("a proxied record was reported as stale:\n%s", got.Summary)
	}
	wantMentions(t, got, "cloudflare", "not a stale record")
	if got.Facts["proxied_by"] != "Cloudflare" {
		t.Errorf("proxied_by fact = %v", got.Facts["proxied_by"])
	}
}

// A half-proxied name has records in both camps. Naming a direct address as
// one the provider answers on would simply be untrue.
func TestProxiedNameNamesOnlyTheProxysOwnAddresses(t *testing.T) {
	env := proxiedEnv(t,
		fake.Records(300, "104.21.5.7"),
		fake.Records(300, "2a02:8071:3d1:1a00::50"))

	got := runProxiedName(context.Background(), env)

	for _, line := range got.Detail {
		if strings.Contains(line, "Cloudflare answers on") && strings.Contains(line, "2a02:8071") {
			t.Errorf("a direct address was attributed to the proxy: %q", line)
		}
	}
	wantMentions(t, got, "cloudflare answers on 104.21.5.7")
}

// The steps after the proxy step have to be read differently, and the report
// has to say so where the reader is looking.
func TestTheProxyChangesWhatTLSAndHTTPMean(t *testing.T) {
	env := testEnv(t, "https://media.example.com")
	env.State.Proxy = "Cloudflare"
	env.TLS = &fake.TLS{Result: &netprobe.TLSResult{HandshakeErr: "remote error: tls: handshake failure"}}

	tlsResult := runTLS(context.Background(), env)
	wantMentions(t, tlsResult, "this certificate is cloudflare's")
	if tlsResult.Facts["proxied_by"] != "Cloudflare" {
		t.Errorf("proxied_by fact = %v", tlsResult.Facts["proxied_by"])
	}

	env.HTTP = &fake.HTTPDoer{Responses: map[string]*http.Response{
		"https://media.example.com/": fake.Response(522, "", map[string]string{"Server": "cloudflare"}),
	}}
	httpResult := runHTTP(context.Background(), env)
	wantMentions(t, httpResult, "this answer came from cloudflare", "the origin is what has to be diagnosed")
}

// The 521/522/523/525 sentence is Cloudflare's. Four of the five built-in
// providers emit none of those codes, and neither does a front end somebody
// registered with --proxy-ranges, so putting another provider's name in front
// of them is the check confidently saying the wrong thing.
func TestProxiedFixKeepsCloudflaresCodesToCloudflare(t *testing.T) {
	cloudflare := runProxiedName(context.Background(), proxiedEnv(t, fake.Records(300, "104.21.5.7"), nil))
	wantMentions(t, cloudflare, "521", "522", "525")

	for addr, name := range map[string]string{
		"151.101.1.140": "Fastly",
		"143.204.0.1":   "Amazon CloudFront",
		"35.190.0.1":    "Google Cloud load balancing",
		"23.32.0.1":     "Akamai",
	} {
		t.Run(name, func(t *testing.T) {
			got := runProxiedName(context.Background(), proxiedEnv(t, fake.Records(300, addr), nil))
			for _, fix := range got.Fix {
				for _, code := range []string{"521", "522", "523", "525"} {
					if strings.Contains(fix, code) {
						t.Errorf("%s was given Cloudflare's %s: %q", name, code, fix)
					}
				}
				if strings.Contains(fix, "Cloudflare") {
					t.Errorf("%s's advice names Cloudflare: %q", name, fix)
				}
			}
			wantMentions(t, got, "failed to reach the origin")
		})
	}
}

// A user's own front end can describe its own codes, and reachdoc then uses
// them rather than the generic sentence.
func TestProxiedFixUsesAProvidersOwnOriginErrors(t *testing.T) {
	table := &netprobe.ProxyTable{Providers: []netprobe.ProxyProvider{{
		Name:         "the VPS in Frankfurt",
		OriginErrors: "nginx logs upstream timed out in /var/log/nginx/error.log.",
		Prefixes:     []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}}}
	env := proxiedEnv(t, fake.Records(300, "203.0.113.9"), nil)
	env.ProxyRanges = table

	got := runProxiedName(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "upstream timed out")
	for _, fix := range got.Fix {
		if strings.Contains(fix, "521") {
			t.Errorf("a user's own front end was given Cloudflare's codes: %q", fix)
		}
	}
}
