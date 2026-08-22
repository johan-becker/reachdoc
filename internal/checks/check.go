// Package checks contains reachdoc's diagnostic chain: an ordered list of
// checks that walk the path from the local process to the public internet.
//
// Every check is a value implementing Check.Run(ctx, env). Everything a check
// touches outside the process comes from Env, and Env holds only interfaces, so
// the whole chain runs in tests with no network, no DNS and no root privileges.
package checks

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// Status is the outcome of a single check. The values are stable strings; they
// appear verbatim in --json output.
type Status string

const (
	// StatusPass means this link in the chain is fine.
	StatusPass Status = "pass"
	// StatusWarn means something is odd or could not be determined, but it does
	// not by itself stop traffic.
	StatusWarn Status = "warn"
	// StatusFail means this is a real breakage. The first failure short-circuits
	// the rest of the chain.
	StatusFail Status = "fail"
	// StatusSkip means the check does not apply to this target.
	StatusSkip Status = "skip"
	// StatusBlocked means an earlier check failed, so running this one would
	// only produce cascading noise.
	StatusBlocked Status = "blocked"
)

// Severity orders statuses for the final verdict: higher is worse.
func (s Status) Severity() int {
	switch s {
	case StatusFail:
		return 3
	case StatusWarn:
		return 2
	case StatusBlocked:
		return 1
	default:
		return 0
	}
}

// Result is what a check reports.
type Result struct {
	// ID is the machine-readable check name, e.g. "local_listener". The runner
	// fills it in from the Check.
	ID string `json:"id"`
	// Title is the human name of the check, filled in by the runner.
	Title string `json:"title"`
	// Status is the outcome.
	Status Status `json:"status"`
	// Summary is one plain-English sentence: what was found.
	Summary string `json:"summary"`
	// Detail holds supporting observations, one per line.
	Detail []string `json:"detail,omitempty"`
	// Fix holds concrete, copy-pasteable remediation steps. Required for any
	// warn or fail that the user can act on.
	Fix []string `json:"fix,omitempty"`
	// Facts is structured data for --json consumers. Keys are documented per
	// check and are part of the JSON schema.
	Facts map[string]any `json:"facts,omitempty"`
	// BlockedBy names the check whose failure stopped this one from running.
	BlockedBy string `json:"blocked_by,omitempty"`
	// Err is the underlying error text, when there was one.
	Err string `json:"error,omitempty"`
	// DurationMS is how long the check took.
	DurationMS int64 `json:"duration_ms"`
}

// Check is one link in the diagnostic chain.
type Check interface {
	ID() string
	Title() string
	Run(ctx context.Context, env *Env) Result
}

// Result constructors. Every check builds its results through these so that the
// required fields are never forgotten.

func pass(summary string) Result { return Result{Status: StatusPass, Summary: summary} }
func warn(summary string) Result { return Result{Status: StatusWarn, Summary: summary} }
func fail(summary string) Result { return Result{Status: StatusFail, Summary: summary} }
func skip(summary string) Result { return Result{Status: StatusSkip, Summary: summary} }

// withStatus sets the outcome on a result that already carries facts, so that
// a check can gather its evidence first and decide the verdict afterwards.
func (r Result) withStatus(status Status, summary string) Result {
	r.Status = status
	r.Summary = summary
	return r
}

func (r Result) withDetail(lines ...string) Result {
	for _, l := range lines {
		if l != "" {
			r.Detail = append(r.Detail, l)
		}
	}
	return r
}

func (r Result) withFix(lines ...string) Result {
	for _, l := range lines {
		if l != "" {
			r.Fix = append(r.Fix, l)
		}
	}
	return r
}

func (r Result) withFact(key string, value any) Result {
	if r.Facts == nil {
		r.Facts = map[string]any{}
	}
	r.Facts[key] = value
	return r
}

func (r Result) withErr(err error) Result {
	if err != nil {
		r.Err = err.Error()
	}
	return r
}

// Env carries everything a check may use. All external interaction goes through
// the interface fields; production wires netprobe implementations, tests wire
// internal/netprobe/fake.
type Env struct {
	// Target is the service being diagnosed.
	Target Target
	// Timeout bounds each individual network operation.
	Timeout time.Duration
	// ContinueOnFail disables short-circuiting, so every check runs even after a
	// failure.
	ContinueOnFail bool
	// External enables the opt-in outside-in port probe.
	External bool
	// WANHint is the WAN address the user read off their router's status page.
	// It is the only way a host behind a router can learn whether it is
	// double-NATted, so it is accepted as input rather than guessed.
	WANHint netip.Addr
	// GOOS is the operating system name used to pick OS-appropriate advice.
	GOOS string
	// Now returns the current time; tests substitute a fixed clock.
	Now func() time.Time
	// TLSRoots is the trust store used to verify certificate chains. nil means
	// the host's system roots.
	TLSRoots *x509.CertPool
	// ProxyRanges places an address inside a known reverse proxy or CDN. nil
	// means the built-in table.
	ProxyRanges *netprobe.ProxyTable
	// Preset is the service being diagnosed, when --preset named one.
	Preset *Preset

	Resolver        netprobe.Resolver
	CompareResolver netprobe.Resolver
	Dialer          netprobe.Dialer
	HTTP            netprobe.HTTPDoer
	Interfaces      netprobe.InterfaceLister
	Listeners       netprobe.ListenerLister
	PortMapper      netprobe.PortMapper
	PathMTU         netprobe.PathMTUReader
	Firewall        netprobe.FirewallInspector
	Gateways        netprobe.GatewayFinder
	Egress          netprobe.EgressAddrer
	PublicIP        netprobe.PublicIPDiscoverer
	TLS             netprobe.TLSProber
	ExternalProber  netprobe.ExternalProber

	// State is shared between checks: later checks read what earlier ones found.
	State *State
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// proxyTable is the range table in use, defaulting to the built-in one so
// that a caller who does not care never has to wire it.
func (e *Env) proxyTable() *netprobe.ProxyTable {
	if e.ProxyRanges == nil {
		e.ProxyRanges = netprobe.DefaultProxyTable()
	}
	return e.ProxyRanges
}

func (e *Env) timeout() time.Duration {
	if e.Timeout <= 0 {
		return 5 * time.Second
	}
	return e.Timeout
}

// State is the running picture of the host, built up as the chain runs: each
// check writes what it learned and later checks read it. Feature areas add
// their own fields to it.
type State struct {
	// Filled in by the local listener check.
	Listeners   []netprobe.Listener
	Bind        BindScope
	ListenAddrs []netip.Addr

	// Filled in by the host interface check.
	LANAddrs []netip.Addr // this host's non-loopback addresses, LAN ones first
	GlobalV6 []netip.Addr // this host's globally routable IPv6 addresses

	// Filled in by the default gateway check.
	Gateways []netprobe.Gateway

	// Filled in by the external reachability check, so that later steps can
	// tell "the port is shut" apart from "the port is open and the LAN cannot
	// reach it", which are opposite diagnoses.
	ExternalPort netprobe.Tristate

	// Filled in by the DNS check.
	DNSA    []netprobe.IPRecord
	DNSAAAA []netprobe.IPRecord

	// Filled in by the reverse-proxy check: the provider the published name
	// resolves into, or "" when it resolves to this line's own addresses.
	Proxy string

	// Filled in by the NAT check.
	EgressV4 netip.Addr
	EgressV6 netip.Addr
	NATv4    NATSituation
	NATv6    NATSituation

	// Filled in by the public IP check, and memoised because the NAT check
	// needs the answer before the public IP check reports it.
	publicOnce bool
	PublicV4   netprobe.PublicAddr
	PublicV6   netprobe.PublicAddr
	PublicErr4 error
	PublicErr6 error
}

// PublicAddrs returns the host's public IPv4 and IPv6 addresses, discovering
// them at most once per run. The NAT check needs them before the public-IP
// check reports them, so the lookup is memoised here rather than ordered.
func (e *Env) PublicAddrs(ctx context.Context) (v4, v6 netprobe.PublicAddr, err4, err6 error) {
	s := e.State
	if s.publicOnce {
		return s.PublicV4, s.PublicV6, s.PublicErr4, s.PublicErr6
	}
	s.publicOnce = true
	if e.PublicIP == nil {
		s.PublicErr4 = fmt.Errorf("no public IP discoverer configured")
		s.PublicErr6 = s.PublicErr4
		return s.PublicV4, s.PublicV6, s.PublicErr4, s.PublicErr6
	}
	c4, cancel4 := context.WithTimeout(ctx, e.timeout())
	s.PublicV4, s.PublicErr4 = e.PublicIP.DiscoverV4(c4)
	cancel4()
	c6, cancel6 := context.WithTimeout(ctx, e.timeout())
	s.PublicV6, s.PublicErr6 = e.PublicIP.DiscoverV6(c6)
	cancel6()
	return s.PublicV4, s.PublicV6, s.PublicErr4, s.PublicErr6
}

// NewState returns an empty State.
func NewState() *State { return &State{} }
