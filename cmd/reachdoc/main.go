// Command reachdoc answers the question "why can't anyone reach my
// self-hosted service?" by walking the whole path from the process on this
// machine to the public internet, in order, and naming the first thing that is
// actually broken.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/johan-becker/reachdoc/internal/checks"
	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/report"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, newSystemEnv))
}

// envFactory builds the environment the chain runs against. Production wires
// the real implementations; the tests wire fakes, which is how the whole
// command is exercised without a network.
type envFactory func(*options) (*checks.Env, error)

// options is the parsed command line.
type options struct {
	target          string
	port            int
	timeout         time.Duration
	watch           time.Duration
	asJSON          bool
	fixScript       bool
	quiet           bool
	verbose         bool
	continueOnFail  bool
	external        bool
	externalProber  string
	resolver        string
	compareResolver string
	wanIP           netip.Addr
	publicV4        netip.Addr
	publicV6        netip.Addr
	color           string
	noColor         bool
	proxyRanges     string
	preset          string
	presetFile      string
	listPresets     bool
	explain         string
	showVersion     bool

	parsedTarget checks.Target
	proxyTable   *netprobe.ProxyTable
	presets      *checks.PresetSet
	presetDef    *checks.Preset
	explanation  checks.Explanation
}

func run(args []string, stdout, stderr io.Writer, newEnv envFactory) int {
	opts, err := parseArgs(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		fmt.Fprintf(stderr, "reachdoc: %v\n", err)
		fmt.Fprintln(stderr, "Run 'reachdoc --help' for usage.")
		return report.ExitUsage
	}
	if opts.showVersion {
		fmt.Fprintf(stdout, "reachdoc %s\n", netprobe.Version)
		return report.ExitOK
	}
	if opts.listPresets {
		writePresets(stdout, opts.presets)
		return report.ExitOK
	}
	if opts.explain != "" {
		if err := report.WriteExplanation(stdout, opts.explanation, report.Options{Color: useColor(opts.color, stdout)}); err != nil {
			fmt.Fprintf(stderr, "reachdoc: %v\n", err)
			return report.ExitFail
		}
		return report.ExitOK
	}

	env, err := newEnv(opts)
	if err != nil {
		fmt.Fprintf(stderr, "reachdoc: %v\n", err)
		return report.ExitUsage
	}

	// Ctrl-C stops the run rather than killing it, so the report of whatever
	// already completed is still printed.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if opts.watch > 0 {
		ticker := time.NewTicker(opts.watch)
		defer ticker.Stop()
		return watchLoop(ctx, stdout, opts, newEnv, ticker.C, time.Now)
	}

	started := time.Now()
	results := checks.Run(ctx, env, checks.Chain())
	doc := report.Build(env.Target, results, started, time.Since(started))

	if opts.fixScript {
		// Printed, never executed. The exit code still reports the diagnosis,
		// the way --json does, so that a script generated in a cron job can be
		// told apart from a clean run.
		if err := report.WriteFixScript(stdout, doc, report.ScriptOptions{
			GOOS:    env.GOOS,
			Command: "reachdoc " + strings.Join(args, " "),
		}); err != nil {
			fmt.Fprintf(stderr, "reachdoc: writing the script: %v\n", err)
			return report.ExitFail
		}
		return doc.ExitCode
	}
	if opts.asJSON {
		if err := report.WriteJSON(stdout, doc); err != nil {
			fmt.Fprintf(stderr, "reachdoc: writing the report: %v\n", err)
			return report.ExitFail
		}
		return doc.ExitCode
	}
	// Colour and the marked glyphs are the same question -- is a person
	// looking at this, or a program -- so they follow one decision.
	decorate := useColor(opts.color, stdout)
	if opts.quiet {
		if err := report.WriteQuiet(stdout, doc, report.Options{Color: decorate}); err != nil {
			fmt.Fprintf(stderr, "reachdoc: writing the report: %v\n", err)
			return report.ExitFail
		}
		return doc.ExitCode
	}
	if err := report.WriteText(stdout, doc, report.Options{
		Color:   decorate,
		Glyphs:  decorate,
		Verbose: opts.verbose,
	}); err != nil {
		fmt.Fprintf(stderr, "reachdoc: writing the report: %v\n", err)
		return report.ExitFail
	}
	return doc.ExitCode
}

// minWatchInterval is the shortest --watch interval reachdoc accepts. A whole
// chain takes seconds when something times out, and comparing a run against
// one that has not finished produces transitions that are an artefact of the
// interval rather than of the network.
const minWatchInterval = 5 * time.Second

const usage = `reachdoc walks the whole path from your service to the public internet, in
order, and names the first thing that is actually broken.

Usage:
  reachdoc [flags] TARGET

TARGET is a host name, a host:port or a URL:
  reachdoc media.example.com:8096
  reachdoc https://media.example.com
  reachdoc --port 22 192.168.1.50
  reachdoc --preset jellyfin media.example.com   (the service's own port and gotchas)

Learning and remediation:
  reachdoc --explain path_mtu     what one check means, at length
  reachdoc --list-presets         the services reachdoc knows
  reachdoc --fix-script TARGET    the remediation as a script, printed and never run
  reachdoc --watch 30s TARGET     only the changes, for a problem that comes and goes

Two of the tables reachdoc ships can be extended without waiting for a release:
--preset-file adds your own services, and --proxy-ranges your own reverse-proxy
or CDN address ranges. Both take a JSON file and win over the built-in entry.

Flags:
`

const epilogue = `
Exit codes, honoured exactly and in every output mode:
  0  nothing reachdoc can check is wrong
  1  at least one check failed
  2  warnings only, or the run was interrupted before it finished
  3  reachdoc was invoked wrongly and nothing ran

Output modes, one at a time:
  (default)     the ordered report and one verdict
  --quiet       the verdict alone, on one line
  --json        the whole run as JSON with a stable schema
  --fix-script  the remediation as a commented shell script, never run
  --watch       only the transitions, as they happen

Colour and the marked glyphs are on when stdout is a terminal, and off when it
is a pipe, when NO_COLOR is set, or when --no-color or --color=never is given.

What leaves this machine:
  By default reachdoc asks a public endpoint what your address looks like from
  outside, and asks one public DNS server for a second opinion on the name.
  Pass --public-ip and --compare-resolver=off to do neither.
  --external is the only flag that tells a third party about your port, and it
  is off unless you both ask for it and name the prober.
`

func parseArgs(args []string, stderr io.Writer) (*options, error) {
	opts := &options{}
	var wanIP, publicIP string

	fs := flag.NewFlagSet("reachdoc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		writeChain(stderr)
		fmt.Fprint(stderr, epilogue)
	}

	fs.IntVar(&opts.port, "port", 0, "TCP `port` to diagnose, overriding any port in TARGET")
	fs.DurationVar(&opts.timeout, "timeout", 5*time.Second, "`budget` for each individual network operation")
	fs.DurationVar(&opts.watch, "watch", 0, "re-run the whole chain every `interval` and print only the transitions, for a problem that comes and goes (e.g. --watch 30s)")
	fs.BoolVar(&opts.asJSON, "json", false, "write the report as JSON with a stable schema")
	fs.BoolVar(&opts.quiet, "quiet", false, "print only the final verdict, on one line, for scripts and cron")
	fs.BoolVar(&opts.fixScript, "fix-script", false, "print the remediation as a commented shell script instead of the report; reachdoc never runs it")
	fs.BoolVar(&opts.verbose, "verbose", false, "show the supporting detail of checks that passed too")
	fs.BoolVar(&opts.continueOnFail, "continue", false, "run every check instead of stopping at the first failure")
	fs.BoolVar(&opts.external, "external", false, "ask an external prober to connect to the port from outside (needs --external-prober)")
	fs.StringVar(&opts.externalProber, "external-prober", "", "`URL` of the port prober to ask; it receives your address and the port and nothing else")
	fs.StringVar(&opts.resolver, "resolver", "", "resolve through this DNS `server` (host[:port]) instead of the system resolver")
	fs.StringVar(&opts.compareResolver, "compare-resolver", "1.1.1.1:53", "DNS `server` for a second opinion, to spot split-horizon setups; \"off\" disables it")
	fs.StringVar(&wanIP, "wan-ip", "", "the WAN `address` from your router's status page; the only way to tell double NAT from carrier-grade NAT")
	fs.StringVar(&publicIP, "public-ip", "", "your public `address`(es), comma separated, instead of discovering them")
	fs.StringVar(&opts.color, "color", "auto", "colourise the report: `auto`, always or never")
	fs.BoolVar(&opts.noColor, "no-color", false, "the same as --color=never; NO_COLOR in the environment does it too")
	fs.StringVar(&opts.proxyRanges, "proxy-ranges", "", "JSON `file` of extra reverse-proxy or CDN address ranges, consulted before the built-in table")
	fs.StringVar(&opts.preset, "preset", "", "the `service` being diagnosed: its default port, and the failures peculiar to it")
	fs.StringVar(&opts.presetFile, "preset-file", "", "JSON `file` of your own service presets, which override the built-in ones by name")
	fs.BoolVar(&opts.listPresets, "list-presets", false, "print the known service presets and exit")
	fs.StringVar(&opts.explain, "explain", "", "explain what one `check` means and why it matters, then exit; the ids are listed below (e.g. --explain path_mtu)")
	fs.BoolVar(&opts.showVersion, "version", false, "print the version and exit")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if opts.showVersion {
		return opts, nil
	}

	// Every flag is checked here, before --list-presets and --explain return.
	// Those two produce output without a target, and validating after them
	// meant "reachdoc --explain nat --color=purpel --json --quiet" exited 0
	// with no error and no colour, while each of those flags on its own with a
	// target was correctly rejected. A rule that only applies to some
	// invocations is not a rule the README can describe.
	if opts.timeout <= 0 {
		return nil, fmt.Errorf("--timeout must be positive, got %s", opts.timeout)
	}
	if opts.port < 0 || opts.port > 65535 {
		return nil, fmt.Errorf("--port %d is out of range 1-65535", opts.port)
	}
	switch opts.color {
	case "auto", "always", "never":
	default:
		return nil, fmt.Errorf("--color must be auto, always or never, got %q", opts.color)
	}
	if opts.noColor {
		if colorGiven(fs) && opts.color == "always" {
			return nil, errors.New("--no-color and --color=always ask for opposite things; pick one")
		}
		opts.color = "never"
	}
	if err := oneOutputMode(fs); err != nil {
		return nil, err
	}
	if opts.watch != 0 && opts.watch < minWatchInterval {
		return nil, fmt.Errorf("--watch %s is shorter than the %s minimum: a chain that has not finished cannot be compared with the one before it", opts.watch, minWatchInterval)
	}
	if opts.external && strings.TrimSpace(opts.externalProber) == "" {
		return nil, errors.New("--external needs --external-prober=URL: reachdoc will not send your address and port to a service it picked for you.\n  " + netprobe.ProbeContract)
	}

	opts.presets = checks.DefaultPresets()
	if opts.presetFile != "" {
		if err := addPresetFile(opts.presets, opts.presetFile); err != nil {
			return nil, err
		}
	}
	if opts.preset != "" {
		var ok bool
		if opts.presetDef, ok = opts.presets.Lookup(opts.preset); !ok {
			return nil, fmt.Errorf("--preset %q is not a service reachdoc knows; the ones it does are %s (--list-presets shows them, --preset-file adds your own)",
				opts.preset, strings.Join(opts.presets.Names(), ", "))
		}
	}
	if opts.listPresets {
		return opts, nil
	}
	if opts.explain != "" {
		var ok bool
		if opts.explanation, ok = checks.Explain(opts.explain); !ok {
			return nil, fmt.Errorf("--explain %q is not a check reachdoc runs; the ones it does are %s",
				opts.explain, strings.Join(checks.ExplainIDs(), ", "))
		}
		return opts, nil
	}

	// Only the target itself is left below them: it is the one requirement
	// those two modes really are exempt from.
	switch fs.NArg() {
	case 0:
		fs.Usage()
		return nil, errors.New("no target given")
	case 1:
		opts.target = fs.Arg(0)
	default:
		return nil, fmt.Errorf("one target at a time, got %d: %s", fs.NArg(), strings.Join(fs.Args(), " "))
	}

	var err error
	if opts.parsedTarget, err = checks.ParseTarget(opts.target, opts.port); err != nil {
		return nil, err
	}
	// A preset supplies the port and scheme the target did not name. What the
	// user typed always wins.
	opts.parsedTarget = checks.ApplyPreset(opts.parsedTarget, opts.presetDef)
	if wanIP != "" {
		if opts.wanIP, err = netip.ParseAddr(strings.TrimSpace(wanIP)); err != nil {
			return nil, fmt.Errorf("--wan-ip: %w", err)
		}
	}
	if publicIP != "" {
		if opts.publicV4, opts.publicV6, err = parsePublicIPs(publicIP); err != nil {
			return nil, err
		}
	}
	if opts.proxyRanges != "" {
		// Read here rather than during wiring: a table that cannot be read is
		// a mistake in the invocation, and the exit code says so before any
		// check has run.
		if opts.proxyTable, err = readProxyTable(opts.proxyRanges); err != nil {
			return nil, err
		}
	}
	return opts, nil
}

// addPresetFile loads a user's own service presets into the set, where they
// replace a built-in of the same name.
func addPresetFile(set *checks.PresetSet, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("--preset-file: %w", err)
	}
	defer f.Close()
	presets, err := checks.LoadPresets(f)
	if err != nil {
		return fmt.Errorf("--preset-file %s: %w", path, err)
	}
	for _, p := range presets {
		set.Add(p)
	}
	return nil
}

// readProxyTable loads a user's own reverse-proxy ranges and puts them in
// front of the built-in table, so that an entry of theirs wins.
func readProxyTable(path string) (*netprobe.ProxyTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("--proxy-ranges: %w", err)
	}
	defer f.Close()
	table, err := netprobe.LoadProxyTable(f)
	if err != nil {
		return nil, fmt.Errorf("--proxy-ranges %s: %w", path, err)
	}
	return netprobe.DefaultProxyTable().Merge(table), nil
}

// colorGiven reports whether --color was named on the command line, as
// opposed to holding its default.
func colorGiven(fs *flag.FlagSet) bool {
	given := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "color" {
			given = true
		}
	})
	return given
}

// outputModes are the flags that each replace the human report with something
// else. They write different things to the same stream, so exactly one of them
// may be given.
var outputModes = []string{"json", "fix-script", "quiet", "watch"}

func oneOutputMode(fs *flag.FlagSet) error {
	var given []string
	fs.Visit(func(f *flag.Flag) {
		for _, mode := range outputModes {
			if f.Name == mode {
				given = append(given, "--"+mode)
			}
		}
	})
	if len(given) > 1 {
		return fmt.Errorf("%s each replace the report with something else and cannot share one stream; pick one",
			strings.Join(given, " and "))
	}
	return nil
}

// parsePublicIPs reads the comma-separated argument of --public-ip and sorts
// the addresses into their families.
func parsePublicIPs(raw string) (v4, v6 netip.Addr, err error) {
	for _, field := range strings.Split(raw, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		addr, perr := netip.ParseAddr(field)
		if perr != nil {
			return v4, v6, fmt.Errorf("--public-ip: %w", perr)
		}
		addr = addr.Unmap()
		if addr.Is4() {
			v4 = addr
		} else {
			v6 = addr
		}
	}
	if !v4.IsValid() && !v6.IsValid() {
		return v4, v6, errors.New("--public-ip: no address given")
	}
	return v4, v6, nil
}

// newSystemEnv wires the real implementations. It performs no I/O: everything
// here is a constructor, so a wiring mistake shows up as a nil interface rather
// than as a hung command.
func newSystemEnv(opts *options) (*checks.Env, error) {
	dialer := netprobe.NewSystemDialer()
	commander := boundedCommander{Commander: netprobe.ExecCommander{}, timeout: netprobe.DefaultCommandTimeout}
	httpClient := newHTTPClient(opts.timeout)

	env := &checks.Env{
		Target:         opts.parsedTarget,
		Timeout:        opts.timeout,
		ContinueOnFail: opts.continueOnFail,
		External:       opts.external,
		WANHint:        opts.wanIP,
		GOOS:           runtime.GOOS,
		Now:            time.Now,
		ProxyRanges:    opts.proxyTable,
		Preset:         opts.presetDef,
		Dialer:         dialer,
		HTTP:           httpClient,
		Interfaces:     netprobe.SystemInterfaces{},
		Listeners:      netprobe.NewSystemListeners(commander),
		// The port mapper talks to the router on this LAN only, and only ever
		// reads: it can discover a mapping, never create one.
		PortMapper: netprobe.NewSystemPortMapper(httpClient, opts.timeout),
		PathMTU:    netprobe.NewSystemPathMTU(commander),
		Firewall:   netprobe.NewSystemFirewall(commander),
		Gateways:   netprobe.NewSystemGateways(commander),
		Egress:     netprobe.SystemEgress{},
		TLS:        netprobe.NewSystemTLS(dialer, opts.timeout),
		State:      checks.NewState(),
	}

	primary, err := resolverFor(opts.resolver, opts.timeout)
	if err != nil {
		return nil, err
	}
	env.Resolver = primary

	compare, err := compareResolverFor(opts.compareResolver, primary, opts.timeout)
	if err != nil {
		return nil, err
	}
	env.CompareResolver = compare

	env.PublicIP = publicIPFor(opts)
	if opts.external {
		env.ExternalProber = netprobe.NewHTTPExternalProber(opts.externalProber, opts.timeout)
	}
	return env, nil
}

func resolverFor(server string, timeout time.Duration) (netprobe.Resolver, error) {
	if strings.TrimSpace(server) == "" {
		return netprobe.SystemResolver{}, nil
	}
	addr, err := withDefaultPort(server, "53")
	if err != nil {
		return nil, fmt.Errorf("--resolver: %w", err)
	}
	return netprobe.NewWireResolver(addr, timeout), nil
}

func compareResolverFor(server string, primary netprobe.Resolver, timeout time.Duration) (netprobe.Resolver, error) {
	server = strings.TrimSpace(server)
	switch strings.ToLower(server) {
	case "", "off", "none", "no":
		return nil, nil
	}
	addr, err := withDefaultPort(server, "53")
	if err != nil {
		return nil, fmt.Errorf("--compare-resolver: %w", err)
	}
	if primary != nil && primary.Name() == addr {
		// Asking the same server twice cannot reveal a split view.
		return nil, nil
	}
	return netprobe.NewWireResolver(addr, timeout), nil
}

// publicIPFor decides where the public address comes from.
//
// --public-ip means "instead of discovering them", so a supplied address turns
// discovery off completely. Falling back to the echo endpoints for the family
// the user did not supply would send an HTTPS request to a third party that the
// user has just asked reachdoc not to contact, and print an address they
// deliberately kept out of the report.
func publicIPFor(opts *options) netprobe.PublicIPDiscoverer {
	if opts.publicV4.IsValid() || opts.publicV6.IsValid() {
		return netprobe.StaticPublicIP{V4: opts.publicV4, V6: opts.publicV6}
	}
	return netprobe.NewHTTPPublicIP(opts.timeout)
}

// newHTTPClient returns a client that does not follow redirects, because
// reachdoc follows them itself in order to report the whole chain.
//
// It uses no proxy, on purpose. reachdoc measures the path from this host to
// the service; a request that goes to HTTPS_PROXY instead measures the proxy,
// reports the proxy's block page as the service's answer, and hands the target
// URL to a third party that the README's "what leaves your machine" table does
// not name.
func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout * 2,
		Transport:     directTransport(timeout),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// directTransport is an HTTP transport that always connects to the host it was
// given, with no proxy in between.
func directTransport(timeout time.Duration) *http.Transport {
	d := &net.Dialer{Timeout: timeout}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
}

// boundedCommander stops a local command that never returns from consuming the
// whole check's budget.
type boundedCommander struct {
	netprobe.Commander
	timeout time.Duration
}

func (b boundedCommander) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return b.Commander.Run(ctx, name, args...)
}

func withDefaultPort(server, port string) (string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", errors.New("no server given")
	}
	if addr, err := netip.ParseAddr(server); err == nil {
		return net.JoinHostPort(addr.String(), port), nil
	}
	host, givenPort, err := net.SplitHostPort(server)
	if err == nil {
		if _, cerr := strconv.Atoi(givenPort); cerr != nil {
			return "", fmt.Errorf("invalid port %q in %q", givenPort, server)
		}
		return net.JoinHostPort(host, givenPort), nil
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) && addrErr.Err == "missing port in address" {
		return net.JoinHostPort(strings.Trim(server, "[]"), port), nil
	}
	return "", err
}

// writeChain prints the diagnostic chain as part of the help, so that every
// step in it is discoverable from the command line and every argument
// --explain accepts is spelled out next to the title the report prints for it.
//
// It is generated from the chain rather than written down, because a list of
// checks maintained by hand is a list that quietly stops matching the program.
func writeChain(w io.Writer) {
	fmt.Fprint(w, `
What it checks, in the order a packet travels. Each id is what --json calls
that step, and what --explain takes as its argument:
`)
	for _, c := range checks.Chain() {
		fmt.Fprintf(w, "  %-18s %s\n", c.ID(), c.Title())
	}
}

// writePresets prints the preset table for --list-presets.
func writePresets(w io.Writer, set *checks.PresetSet) {
	fmt.Fprintln(w, "reachdoc knows these services. Name one with --preset.")
	fmt.Fprintln(w)
	for _, p := range set.All() {
		fmt.Fprintf(w, "  %-16s %-17s %-6s %s\n", p.Name, p.PortsCSV(), p.Scheme, p.Summary)
		if len(p.Aliases) > 0 {
			fmt.Fprintf(w, "  %-16s also known as %s\n", "", strings.Join(p.Aliases, ", "))
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Each one knows its default ports and the failures peculiar to it: the")
	fmt.Fprintln(w, "configuration mistakes that answer the packet and refuse the request.")
	fmt.Fprintln(w, "--preset-file FILE adds your own, and overrides a built-in of the same name.")
}

// useColor decides whether to emit ANSI sequences. NO_COLOR is honoured
// because it is the convention every other tool follows.
func useColor(mode string, out io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	switch mode {
	case "always":
		return true
	case "never":
		return false
	default:
		return isTerminal(out)
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
