package main

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/checks"
	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
	"github.com/johan-becker/reachdoc/internal/report"
)

var fixedNow = time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC)

// fakeEnv builds an environment entirely out of in-memory fakes, so the whole
// command -- parsing, the chain, the report, the exit code -- runs with no
// network at all. mutate adjusts the host being simulated.
func fakeEnv(mutate func(*checks.Env)) envFactory {
	return func(opts *options) (*checks.Env, error) {
		env := &checks.Env{
			Target:         opts.parsedTarget,
			Timeout:        opts.timeout,
			ContinueOnFail: opts.continueOnFail,
			External:       opts.external,
			WANHint:        opts.wanIP,
			GOOS:           "linux",
			Now:            func() time.Time { return fixedNow },
			Preset:         opts.presetDef,
			TLSRoots:       x509.NewCertPool(),
			State:          checks.NewState(),

			Listeners: &fake.Listeners{Src: "/proc/net/tcp", List: []netprobe.Listener{
				fake.Listening("0.0.0.0:8096", 4242, "jellyfin"),
			}},
			Firewall: &fake.Firewall{List: []netprobe.FirewallStatus{{
				Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.Yes,
				Summary: "ufw is active and allows 8096/tcp from anywhere.",
			}}},
			Interfaces: &fake.Interfaces{List: []netprobe.Interface{
				fake.IfaceMTU("lo", 65536, true, true, "127.0.0.1/8"),
				fake.IfaceMTU("enp3s0", 1500, true, false, "192.168.1.50/24"),
			}},
			PathMTU: &fake.PathMTU{Reading: netprobe.MTUReading{
				Interface: "enp3s0", RouteMTU: 1500, Source: "ip route get 192.0.2.1",
			}},
			Dialer: &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{
				"192.168.1.50:8096": netprobe.OutcomeConnected,
				"192.168.1.1:80":    netprobe.OutcomeRefused,
				// A router that hairpins: the line's own public address
				// answers from inside the LAN as well as from outside.
				"45.83.12.9:8096": netprobe.OutcomeConnected,
			}},
			Gateways: &fake.Gateways{List: []netprobe.Gateway{fake.Gateway("192.168.1.1", "enp3s0")}},
			Egress:   &fake.Egress{V4: netip.MustParseAddr("192.168.1.50")},
			PublicIP: &fake.PublicIP{
				V4:   fake.Public("45.83.12.9", "https://api.ipify.org"),
				Err6: errNoIPv6,
			},
			Resolver: &fake.Resolver{
				Label: "system",
				A:     map[string][]netprobe.IPRecord{"media.example.com": fake.Records(300, "45.83.12.9")},
			},
			HTTP: &fake.HTTPDoer{Responses: map[string]*http.Response{
				"http://media.example.com:8096/": fake.Response(200, "ok", nil),
			}},
		}
		if mutate != nil {
			mutate(env)
		}
		return env, nil
	}
}

type staticError string

func (e staticError) Error() string { return string(e) }

const errNoIPv6 = staticError("no endpoint reported an IPv6 address")

func TestRunReportsAHealthyHost(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--color=never", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil))

	if code != report.ExitOK {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitOK, out.String())
	}
	for _, want := range []string{"Local listener", "NOTHING BROKEN HERE", "(exit 0)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not contain %q\n---\n%s", want, out.String())
		}
	}
	if errOut.Len() != 0 {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestRunFindsALoopbackBindAndStopsThere(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--color=never", "http://media.example.com:8096"}, &out, &errOut,
		fakeEnv(func(env *checks.Env) {
			env.Listeners = &fake.Listeners{List: []netprobe.Listener{
				fake.Listening("127.0.0.1:8096", 4242, "jellyfin"),
			}}
		}))

	if code != report.ExitFail {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitFail, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"MOST LIKELY CAUSE",
		"Local listener",
		"loopback",
		"0.0.0.0",
		"Not run: an earlier step already failed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not contain %q\n---\n%s", want, text)
		}
	}
}

func TestRunContinuesPastFailuresWhenAsked(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--color=never", "--continue", "http://media.example.com:8096"}, &out, &errOut,
		fakeEnv(func(env *checks.Env) {
			env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("127.0.0.1:8096", 1, "x")}}
		}))

	if code != report.ExitFail {
		t.Fatalf("exit = %d", code)
	}
	if strings.Contains(out.String(), "Not run: an earlier step already failed") {
		t.Errorf("--continue must run the whole chain\n%s", out.String())
	}
}

func TestRunCarrierGradeNATVerdict(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--color=never", "--wan-ip=100.72.4.9", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil))

	if code != report.ExitFail {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{"carrier-grade NAT", "100.64.0.0/10", "What to do"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not contain %q\n---\n%s", want, text)
		}
	}
}

func TestRunJSONOutput(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--json", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil))

	var doc map[string]any
	if err := json.Unmarshal([]byte(out.String()), &doc); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if int(doc["exit_code"].(float64)) != code {
		t.Errorf("exit_code %v does not match the process exit %d", doc["exit_code"], code)
	}
	if doc["tool"] != "reachdoc" || doc["version"] != netprobe.Version {
		t.Errorf("document = %v %v", doc["tool"], doc["version"])
	}
	results := doc["results"].([]any)
	if len(results) != len(checks.Chain()) {
		t.Errorf("results = %d, want one per check (%d)", len(results), len(checks.Chain()))
	}
	// The human report must not leak into the JSON stream.
	if strings.Contains(out.String(), "MOST LIKELY CAUSE") {
		t.Error("--json emitted the text report as well")
	}
}

func TestRunWarnOnlyExitsTwo(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--color=never", "http://media.example.com:8096"}, &out, &errOut,
		fakeEnv(func(env *checks.Env) {
			env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
				Tool: "nftables", Present: true, PortAllowed: netprobe.Unknown,
				Summary: "The nftables ruleset could not be read.",
			}}}
		}))

	if code != report.ExitWarn {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitWarn, out.String())
	}
}

func TestRunVersion(t *testing.T) {
	var out, errOut strings.Builder
	if code := run([]string{"--version"}, &out, &errOut, fakeEnv(nil)); code != report.ExitOK {
		t.Fatalf("exit = %d", code)
	}
	if got := strings.TrimSpace(out.String()); got != "reachdoc "+netprobe.Version {
		t.Errorf("output = %q", got)
	}
}

func TestRunHelpExitsZero(t *testing.T) {
	var out, errOut strings.Builder
	if code := run([]string{"--help"}, &out, &errOut, fakeEnv(nil)); code != report.ExitOK {
		t.Fatalf("exit = %d, want %d", code, report.ExitOK)
	}
	if !strings.Contains(errOut.String(), "Usage:") {
		t.Errorf("usage was not printed:\n%s", errOut.String())
	}
}

func TestRunUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no target", nil, "no target given"},
		{"two targets", []string{"a.example.com", "b.example.com"}, "one target at a time"},
		{"unknown flag", []string{"--nope", "a.example.com"}, "flag provided but not defined"},
		{"bad port", []string{"--port=70000", "a.example.com"}, "out of range"},
		{"bad timeout", []string{"--timeout=0", "a.example.com"}, "must be positive"},
		{"bad colour mode", []string{"--color=maybe", "a.example.com"}, "must be auto, always or never"},
		{"external without a prober", []string{"--external", "a.example.com"}, "--external needs --external-prober"},
		{"bad wan address", []string{"--wan-ip=not-an-address", "a.example.com"}, "--wan-ip"},
		{"bad public address", []string{"--public-ip=nonsense", "a.example.com"}, "--public-ip"},
		{"unparseable target", []string{"http://"}, "no host"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut strings.Builder
			code := run(tc.args, &out, &errOut, fakeEnv(nil))
			if code != report.ExitUsage {
				t.Fatalf("exit = %d, want %d (stderr: %s)", code, report.ExitUsage, errOut.String())
			}
			if !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("stderr does not mention %q:\n%s", tc.want, errOut.String())
			}
			if out.Len() != 0 {
				t.Errorf("a usage error must write nothing to stdout, got %q", out.String())
			}
		})
	}
}

func TestParseArgsDefaults(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"media.example.com:8096"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.timeout != 5*time.Second {
		t.Errorf("timeout = %s", opts.timeout)
	}
	if opts.compareResolver != "1.1.1.1:53" {
		t.Errorf("compare-resolver = %q", opts.compareResolver)
	}
	if opts.external || opts.asJSON || opts.verbose || opts.continueOnFail {
		t.Errorf("a flag defaults to on: %+v", opts)
	}
	if opts.parsedTarget.Host != "media.example.com" || opts.parsedTarget.Port != 8096 {
		t.Errorf("target = %+v", opts.parsedTarget)
	}
}

func TestParseArgsPortOverridesTheTarget(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--port=9000", "media.example.com:8096"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.parsedTarget.Port != 9000 {
		t.Errorf("port = %d", opts.parsedTarget.Port)
	}
}

func TestParsePublicIPs(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		wantV4 string
		wantV6 string
		bad    bool
	}{
		{name: "ipv4", in: "45.83.12.9", wantV4: "45.83.12.9"},
		{name: "ipv6", in: "2a02:8071:3d1:1a00::50", wantV6: "2a02:8071:3d1:1a00::50"},
		{name: "both", in: "45.83.12.9, 2a02:8071:3d1:1a00::50", wantV4: "45.83.12.9", wantV6: "2a02:8071:3d1:1a00::50"},
		{name: "ipv4 in ipv6 form is still ipv4", in: "::ffff:45.83.12.9", wantV4: "45.83.12.9"},
		{name: "nonsense", in: "hello", bad: true},
		{name: "empty", in: " , ", bad: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6, err := parsePublicIPs(tc.in)
			if tc.bad {
				if err == nil {
					t.Fatalf("parsePublicIPs(%q) accepted nonsense", tc.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("parsePublicIPs(%q): %v", tc.in, err)
			}
			if got := addrOrEmpty(v4); got != tc.wantV4 {
				t.Errorf("v4 = %q, want %q", got, tc.wantV4)
			}
			if got := addrOrEmpty(v6); got != tc.wantV6 {
				t.Errorf("v6 = %q, want %q", got, tc.wantV6)
			}
		})
	}
}

func addrOrEmpty(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func TestWithDefaultPort(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "1.1.1.1", want: "1.1.1.1:53"},
		{in: "1.1.1.1:5353", want: "1.1.1.1:5353"},
		{in: "2606:4700:4700::1111", want: "[2606:4700:4700::1111]:53"},
		{in: "[2606:4700:4700::1111]:53", want: "[2606:4700:4700::1111]:53"},
		{in: "dns.example.com", want: "dns.example.com:53"},
		{in: "dns.example.com:domain", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tc := range tests {
		got, err := withDefaultPort(tc.in, "53")
		if tc.wantErr {
			if err == nil {
				t.Errorf("withDefaultPort(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("withDefaultPort(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("withDefaultPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNewSystemEnvWiresEveryInterface(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{
		"--resolver=9.9.9.9",
		"--public-ip=45.83.12.9",
		"--external", "--external-prober=https://probe.example/",
		"https://media.example.com",
	}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}

	env, err := newSystemEnv(opts)
	if err != nil {
		t.Fatalf("newSystemEnv: %v", err)
	}
	for name, wired := range map[string]any{
		"Resolver":        env.Resolver,
		"CompareResolver": env.CompareResolver,
		"Dialer":          env.Dialer,
		"HTTP":            env.HTTP,
		"Interfaces":      env.Interfaces,
		"Listeners":       env.Listeners,
		"PortMapper":      env.PortMapper,
		"PathMTU":         env.PathMTU,
		"Firewall":        env.Firewall,
		"Gateways":        env.Gateways,
		"Egress":          env.Egress,
		"PublicIP":        env.PublicIP,
		"TLS":             env.TLS,
		"ExternalProber":  env.ExternalProber,
		"State":           env.State,
	} {
		if wired == nil {
			t.Errorf("%s was not wired", name)
		}
	}
	if env.Resolver.Name() != "9.9.9.9:53" {
		t.Errorf("resolver = %q", env.Resolver.Name())
	}
}

func TestNewSystemEnvLeavesTheProberOutUnlessExternalIsGiven(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--external-prober=https://probe.example/", "https://media.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	env, err := newSystemEnv(opts)
	if err != nil {
		t.Fatalf("newSystemEnv: %v", err)
	}
	if env.ExternalProber != nil {
		t.Error("naming a prober must not be enough to enable the probe")
	}
}

func TestCompareResolverIsDroppedWhenItWouldRepeatThePrimary(t *testing.T) {
	primary := netprobe.NewWireResolver("1.1.1.1:53", time.Second)

	got, err := compareResolverFor("1.1.1.1", primary, time.Second)
	if err != nil {
		t.Fatalf("compareResolverFor: %v", err)
	}
	if got != nil {
		t.Error("asking the same server twice cannot reveal a split view")
	}

	for _, off := range []string{"off", "OFF", "none", ""} {
		got, err := compareResolverFor(off, netprobe.SystemResolver{}, time.Second)
		if err != nil || got != nil {
			t.Errorf("compareResolverFor(%q) = %v, %v", off, got, err)
		}
	}

	got, err = compareResolverFor("9.9.9.9", netprobe.SystemResolver{}, time.Second)
	if err != nil || got == nil || got.Name() != "9.9.9.9:53" {
		t.Errorf("compareResolverFor(9.9.9.9) = %v, %v", got, err)
	}
}

func TestUseColor(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	var buf strings.Builder
	if useColor("always", &buf) != true {
		t.Error("--color=always must colourise even a non-terminal")
	}
	if useColor("never", &buf) != false {
		t.Error("--color=never must not colourise")
	}
	if useColor("auto", &buf) != false {
		t.Error("--color=auto must not colourise a non-terminal")
	}

	t.Setenv("NO_COLOR", "1")
	if useColor("always", &buf) != false {
		t.Error("NO_COLOR must win over --color=always")
	}
}

// --public-ip is documented as "instead of discovering them", and SECURITY.md
// lists it as the switch that turns public-address discovery off. Falling back
// to the echo endpoints for the family the user did not supply contacts a
// third party they asked reachdoc not to contact, and prints an address they
// deliberately kept out of the report.
func TestPublicIPFlagTurnsDiscoveryOff(t *testing.T) {
	for _, arg := range []string{"--public-ip=203.0.113.10", "--public-ip=2001:db8::1", "--public-ip=203.0.113.10,2001:db8::1"} {
		var errOut strings.Builder
		opts, err := parseArgs([]string{arg, "https://media.example.com"}, &errOut)
		if err != nil {
			t.Fatalf("parseArgs(%s): %v", arg, err)
		}
		got := publicIPFor(opts)
		if _, ok := got.(netprobe.StaticPublicIP); !ok {
			t.Errorf("%s: discoverer = %T, want a static one with no fallback to the echo endpoints", arg, got)
		}
	}

	var errOut strings.Builder
	opts, err := parseArgs([]string{"https://media.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if _, ok := publicIPFor(opts).(*netprobe.HTTPPublicIP); !ok {
		t.Error("without --public-ip the addresses must still be discovered")
	}
}

// A proxy would measure the proxy's path rather than the service's, report the
// proxy's block page as the service's answer, and disclose the target URL to a
// third party the README does not name.
func TestProbeClientsIgnoreProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")

	req, err := http.NewRequest(http.MethodGet, "https://media.example.com/", nil)
	if err != nil {
		t.Fatalf("building a request: %v", err)
	}
	for name, client := range map[string]*http.Client{
		"http check":      newHTTPClient(time.Second),
		"external prober": externalProberClient(t),
	} {
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Errorf("%s: transport = %T, want an explicit one rather than http.DefaultTransport", name, client.Transport)
			continue
		}
		if transport.Proxy != nil {
			proxy, err := transport.Proxy(req)
			if err == nil && proxy != nil {
				t.Errorf("%s: request would go to the proxy %s", name, proxy)
			}
		}
	}
}

func externalProberClient(t *testing.T) *http.Client {
	t.Helper()
	prober := netprobe.NewHTTPExternalProber("https://probe.example/check", time.Second)
	client, ok := prober.Client.(*http.Client)
	if !ok {
		t.Fatalf("prober client = %T", prober.Client)
	}
	return client
}

func TestProxyRangesFileExtendsTheBuiltInTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ranges.json")
	if err := os.WriteFile(path, []byte(`{"providers":[
	  {"name":"the VPS in Frankfurt","note":"my own front end","prefixes":["198.51.100.0/24"]}
	]}`), 0o600); err != nil {
		t.Fatalf("writing the table: %v", err)
	}

	var errOut strings.Builder
	opts, err := parseArgs([]string{"--proxy-ranges=" + path, "https://media.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	got, ok := opts.proxyTable.Lookup(netip.MustParseAddr("198.51.100.4"))
	if !ok || got.Name != "the VPS in Frankfurt" {
		t.Fatalf("lookup = %+v, %v", got, ok)
	}
	if _, ok := opts.proxyTable.Lookup(netip.MustParseAddr("104.21.5.7")); !ok {
		t.Error("the built-in Cloudflare ranges have to survive the merge")
	}
}

func TestProxyRangesFileIsAUsageErrorWhenItCannotBeRead(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--proxy-ranges=/nonexistent/ranges.json", "https://media.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	if !strings.Contains(errOut.String(), "--proxy-ranges") {
		t.Errorf("stderr = %q, want it to name the flag", errOut.String())
	}
}

func TestPresetSuppliesThePortAndScheme(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--preset=jellyfin", "media.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.parsedTarget.Port != 8096 || opts.parsedTarget.Scheme != "http" {
		t.Errorf("target = %s (%s), want port 8096 over http", opts.parsedTarget, opts.parsedTarget.Scheme)
	}
	if opts.presetDef == nil || opts.presetDef.Name != "jellyfin" {
		t.Errorf("preset = %v", opts.presetDef)
	}
}

// A preset is a default. What the user typed has to survive it.
func TestPresetDoesNotOverrideAnExplicitPort(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--preset=jellyfin", "--port=9096", "media.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.parsedTarget.Port != 9096 {
		t.Errorf("port = %d, want 9096", opts.parsedTarget.Port)
	}
}

func TestUnknownPresetNamesTheOnesThatExist(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--preset=owncloud", "cloud.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	for _, want := range []string{"owncloud", "nextcloud", "--list-presets"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr does not mention %q: %s", want, errOut.String())
		}
	}
}

func TestListPresetsPrintsTheTableAndExitsZero(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--list-presets"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitOK {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitOK, errOut.String())
	}
	for _, want := range []string{"nextcloud", "jellyfin", "home-assistant", "also known as homeassistant, hass", "25565", "--preset-file"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the listing does not contain %q\n---\n%s", want, out.String())
		}
	}
}

func TestPresetFileAddsAndOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "presets.json")
	if err := os.WriteFile(path, []byte(`{"presets":[
	  {"name":"paperless","ports":[8000],"scheme":"http","summary":"Paperless-ngx",
	   "gotchas":["PAPERLESS_URL has to name the external address or every upload is rejected as a CSRF failure."],
	   "fix":["Set PAPERLESS_URL and restart."]}
	]}`), 0o600); err != nil {
		t.Fatalf("writing the preset file: %v", err)
	}

	var errOut strings.Builder
	opts, err := parseArgs([]string{"--preset-file=" + path, "--preset=paperless", "docs.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.parsedTarget.Port != 8000 {
		t.Errorf("port = %d, want 8000", opts.parsedTarget.Port)
	}
	if _, ok := opts.presets.Lookup("jellyfin"); !ok {
		t.Error("a user's file must add to the built-in presets, not replace the set")
	}
}

func TestPresetFileIsAUsageErrorWhenItCannotBeRead(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--preset-file=/nonexistent/presets.json", "media.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	if !strings.Contains(errOut.String(), "--preset-file") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

// When every packet arrives and the service still refuses the request, the
// preset's own advice is the last useful thing reachdoc can say, so the
// verdict has to carry it.
func TestPresetAdviceReachesTheVerdictOnAHealthyHost(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--color=never", "--preset=jellyfin", "media.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitOK {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitOK, out.String())
	}
	for _, want := range []string{
		"NOTHING BROKEN HERE",
		"the service's own configuration",
		"Published server URLs",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not contain %q\n---\n%s", want, out.String())
		}
	}
}

func TestExplainPrintsTheLongFormAndExitsZero(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--explain=path_mtu"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitOK {
		t.Fatalf("exit = %d, want %d: %s", code, report.ExitOK, errOut.String())
	}
	// The rendered text is wrapped to the terminal, so assert on the words.
	flowed := strings.Join(strings.Fields(out.String()), " ")
	for _, want := range []string{"Path MTU and MSS", "(path_mtu)", "1492", "fragmentation needed"} {
		if !strings.Contains(flowed, want) {
			t.Errorf("the explanation does not contain %q\n---\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "MOST LIKELY CAUSE") {
		t.Error("--explain must not run the chain")
	}
}

func TestExplainNeedsNoTarget(t *testing.T) {
	var errOut strings.Builder
	if _, err := parseArgs([]string{"--explain=nat"}, &errOut); err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
}

func TestExplainAnUnknownCheckListsTheRealOnes(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--explain=mtu"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	for _, want := range []string{"path_mtu", "local_listener", "hairpin_nat"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr does not name %q: %s", want, errOut.String())
		}
	}
}

func TestExplainEveryCheckRenders(t *testing.T) {
	for _, id := range checks.ExplainIDs() {
		t.Run(id, func(t *testing.T) {
			var out, errOut strings.Builder
			if code := run([]string{"--explain=" + id}, &out, &errOut, fakeEnv(nil)); code != report.ExitOK {
				t.Fatalf("exit = %d: %s", code, errOut.String())
			}
			if out.Len() < 400 {
				t.Errorf("the explanation of %q rendered %d bytes", id, out.Len())
			}
		})
	}
}

func TestFixScriptPrintsAScriptRatherThanAReport(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--fix-script", "http://media.example.com:8096"}, &out, &errOut,
		fakeEnv(func(env *checks.Env) {
			env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
				Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.No,
				DefaultInboundDeny: netprobe.Yes,
				Summary:            "ufw is active and has no rule for 8096/tcp.",
			}}}
		}))

	if code != report.ExitFail {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitFail, out.String())
	}
	got := out.String()
	if !strings.HasPrefix(got, "#!/bin/sh\n") {
		t.Fatalf("no shebang:\n%s", got)
	}
	if strings.Contains(got, "MOST LIKELY CAUSE") {
		t.Errorf("the human report leaked into the script:\n%s", got)
	}
	if !strings.Contains(got, "sudo ufw allow 8096/tcp") {
		t.Errorf("the remediation command is missing:\n%s", got)
	}
	if !strings.Contains(strings.Join(strings.Fields(got), " "), "reachdoc did not run any of this") {
		t.Errorf("the safety statement is missing:\n%s", got)
	}
}

func TestFixScriptAndJSONTogetherIsAUsageError(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--json", "--fix-script", "media.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	if !strings.Contains(errOut.String(), "pick one") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestFixScriptOnAHealthyHostIsEmptyOnPurpose(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--fix-script", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitOK {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitOK, out.String())
	}
	if !strings.Contains(out.String(), "found nothing that needs a command") {
		t.Errorf("an empty script has to say why:\n%s", out.String())
	}
}

func TestQuietPrintsTheVerdictAndNothingElse(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--quiet", "http://media.example.com:8096"}, &out, &errOut,
		fakeEnv(func(env *checks.Env) {
			env.Listeners = &fake.Listeners{List: []netprobe.Listener{
				fake.Listening("127.0.0.1:8096", 4242, "jellyfin"),
			}}
		}))

	if code != report.ExitFail {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitFail, out.String())
	}
	got := out.String()
	if strings.Count(got, "\n") != 1 {
		t.Fatalf("--quiet printed more than one line:\n%s", got)
	}
	if !strings.HasPrefix(got, "fail  Local listener:") {
		t.Errorf("quiet line = %q", got)
	}
	if !strings.Contains(got, "loopback") {
		t.Errorf("the cause is missing: %q", got)
	}
	for _, unwanted := range []string{"MOST LIKELY CAUSE", "Not run", "reachdoc " + netprobe.Version} {
		if strings.Contains(got, unwanted) {
			t.Errorf("--quiet leaked %q: %s", unwanted, got)
		}
	}
}

func TestQuietOnACleanRunStillExitsZero(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--quiet", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitOK {
		t.Fatalf("exit = %d, want %d\n%s", code, report.ExitOK, out.String())
	}
	if !strings.HasPrefix(out.String(), "pass  ") {
		t.Errorf("quiet line = %q", out.String())
	}
}

func TestOnlyOneOutputModeAtATime(t *testing.T) {
	tests := [][]string{
		{"--json", "--quiet", "media.example.com"},
		{"--quiet", "--fix-script", "media.example.com"},
		{"--json", "--fix-script", "media.example.com"},
		{"--watch=30s", "--quiet", "media.example.com"},
		{"--watch=30s", "--json", "media.example.com"},
	}
	for _, args := range tests {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			var out, errOut strings.Builder
			if code := run(args, &out, &errOut, fakeEnv(nil)); code != report.ExitUsage {
				t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
			}
			if !strings.Contains(errOut.String(), "pick one") {
				t.Errorf("stderr = %q", errOut.String())
			}
		})
	}
}

func TestNoColorIsTheSameAsColorNever(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--no-color", "media.example.com"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.color != "never" {
		t.Errorf("color = %q, want never", opts.color)
	}
}

func TestNoColorAndColorAlwaysContradictEachOther(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--no-color", "--color=always", "media.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	if !strings.Contains(errOut.String(), "opposite things") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

// Everything that is not a terminal gets the ASCII glyphs and no escapes: a
// pipe, a log file, a CI transcript, a NO_COLOR environment.
func TestAPipedReportIsPlainASCII(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	var out, errOut strings.Builder
	if code := run([]string{"http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil)); code != report.ExitOK {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	got := out.String()
	if strings.Contains(got, "\033[") {
		t.Errorf("ANSI escapes reached a pipe:\n%q", got)
	}
	if !strings.Contains(got, " +  Local listener") {
		t.Errorf("a piped report has to use the ASCII glyphs:\n%s", got)
	}
	if strings.ContainsAny(got, "✓✗") {
		t.Errorf("the marked glyphs reached a pipe:\n%s", got)
	}
}

func TestColorAlwaysBringsTheMarkedGlyphsWithIt(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	var out, errOut strings.Builder
	if code := run([]string{"--color=always", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil)); code != report.ExitOK {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	got := out.String()
	if !strings.Contains(got, "\033[") {
		t.Errorf("--color=always produced no colour:\n%q", got)
	}
	// The glyph is wrapped in its own colour, so the two are not adjacent.
	if !strings.Contains(got, "✓") || !strings.Contains(got, "Local listener") {
		t.Errorf("colour and glyphs are one decision:\n%s", got)
	}
}

func TestNoColorEnvironmentSuppressesBoth(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out, errOut strings.Builder
	if code := run([]string{"--color=always", "http://media.example.com:8096"}, &out, &errOut, fakeEnv(nil)); code != report.ExitOK {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	got := out.String()
	if strings.Contains(got, "\033[") || strings.ContainsAny(got, "✓✗") {
		t.Errorf("NO_COLOR has to win over --color=always:\n%q", got)
	}
}

// The exit codes are an interface: scripts depend on them, so every output
// mode has to return the same one for the same run.
func TestExitCodesAreHonouredInEveryOutputMode(t *testing.T) {
	hosts := map[string]struct {
		mutate func(*checks.Env)
		want   int
	}{
		"a healthy host": {mutate: nil, want: report.ExitOK},
		"a failure": {want: report.ExitFail, mutate: func(env *checks.Env) {
			env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("127.0.0.1:8096", 4242, "jellyfin")}}
		}},
		"a warning only": {want: report.ExitWarn, mutate: func(env *checks.Env) {
			env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
				Tool: "ufw", Present: true, PortAllowed: netprobe.Unknown,
				Summary: "The ufw status could not be read.",
			}}}
		}},
	}
	modes := map[string][]string{
		"report":     {},
		"quiet":      {"--quiet"},
		"json":       {"--json"},
		"fix-script": {"--fix-script"},
	}
	for hostName, host := range hosts {
		for modeName, flags := range modes {
			t.Run(hostName+" as "+modeName, func(t *testing.T) {
				var out, errOut strings.Builder
				args := append(append([]string{}, flags...), "http://media.example.com:8096")
				code := run(args, &out, &errOut, fakeEnv(host.mutate))
				if code != host.want {
					t.Errorf("exit = %d, want %d\n%s", code, host.want, out.String())
				}
				if out.Len() == 0 {
					t.Error("no output at all")
				}
			})
		}
	}
}

func TestUsageErrorsAlwaysExitThree(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--port=70000", "media.example.com"},
		{"--timeout=0", "media.example.com"},
		{"--color=purple", "media.example.com"},
		{"--external", "media.example.com"},
		{"--preset=owncloud", "media.example.com"},
		{"--explain=nonsense"},
		{"--watch=1s", "media.example.com"},
		{"media.example.com", "other.example.com"},
	} {
		var out, errOut strings.Builder
		if code := run(args, &out, &errOut, fakeEnv(nil)); code != report.ExitUsage {
			t.Errorf("%v: exit = %d, want %d", args, code, report.ExitUsage)
		}
	}
}

// --list-presets and --explain returned before the flag values were checked,
// so contradictory flags were silently accepted -- while each of them on its
// own with a target was correctly rejected with exit 3. A rule that applies
// only to some invocations is not a rule the README can describe.
func TestListPresetsAndExplainValidateTheirFlagsToo(t *testing.T) {
	for _, args := range [][]string{
		{"--explain=nat", "--color=purple"},
		{"--explain=nat", "--json", "--quiet"},
		{"--explain=nat", "--external"},
		{"--explain=nat", "--watch=1s"},
		{"--explain=nat", "--timeout=0"},
		{"--list-presets", "--color=purple"},
		{"--list-presets", "--json", "--quiet"},
		{"--list-presets", "--watch=1s"},
		{"--list-presets", "--port=70000"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, errOut strings.Builder
			if code := run(args, &out, &errOut, fakeEnv(nil)); code != report.ExitUsage {
				t.Errorf("exit = %d, want %d (stdout: %q)", code, report.ExitUsage, out.String())
			}
			if out.Len() != 0 {
				t.Errorf("a usage error must write nothing to stdout, got %q", out.String())
			}
		})
	}
}

// Both modes still work with the flags they are allowed, and neither needs a
// target.
func TestListPresetsAndExplainStillWorkOnTheirOwn(t *testing.T) {
	for _, args := range [][]string{
		{"--explain=nat"},
		{"--explain=nat", "--color=never"},
		{"--list-presets"},
		{"--list-presets", "--no-color"},
		{"--list-presets", "--quiet"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, errOut strings.Builder
			code := run(args, &out, &errOut, fakeEnv(nil))
			if code != report.ExitOK {
				t.Errorf("exit = %d, want %d (stderr: %s)", code, report.ExitOK, errOut.String())
			}
			if out.Len() == 0 {
				t.Error("nothing was printed")
			}
		})
	}
}
