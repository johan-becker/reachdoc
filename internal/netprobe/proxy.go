package netprobe

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

// ProxyProvider is a reverse proxy or CDN whose published address ranges are
// known, together with the one thing worth saying about diagnosing an origin
// behind it.
type ProxyProvider struct {
	Name string `json:"name"`
	// Note is provider-specific advice, shown when a name resolves into these
	// ranges.
	Note string `json:"note,omitempty"`
	// OriginErrors says how this provider reports a failure of the origin
	// rather than of itself, which no two of them spell the same way:
	// Cloudflare's 521/522/523/525 mean nothing to Fastly, CloudFront, Google
	// or Akamai, and nothing at all to a reverse proxy of your own. Empty
	// means the report gives the generic advice instead of inventing codes.
	OriginErrors string `json:"origin_errors,omitempty"`
	// Prefixes are the address ranges, in both families.
	Prefixes []netip.Prefix `json:"-"`
	// RawPrefixes is how prefixes are written in a user's table file.
	RawPrefixes []string `json:"prefixes"`
}

// ProxyTable maps addresses onto the provider that announces them.
//
// It is deliberately a static table rather than a lookup: reachdoc resolves a
// name and has to say what the answer means without asking anybody. That means
// the table is a snapshot and can go stale, which is why it is user-extensible
// and why the report says where a match came from.
type ProxyTable struct {
	Providers []ProxyProvider
}

// Lookup returns the provider announcing an address.
func (t *ProxyTable) Lookup(a netip.Addr) (ProxyProvider, bool) {
	if t == nil || !a.IsValid() {
		return ProxyProvider{}, false
	}
	addr := a.Unmap().WithZone("")
	for _, p := range t.Providers {
		for _, prefix := range p.Prefixes {
			if prefix.Contains(addr) {
				return p, true
			}
		}
	}
	return ProxyProvider{}, false
}

// Names lists the providers in the table, for the report and for --help.
func (t *ProxyTable) Names() []string {
	if t == nil {
		return nil
	}
	out := make([]string, 0, len(t.Providers))
	for _, p := range t.Providers {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

// Merge returns a table where the given providers are consulted first, so a
// user's own entries win over the built-in ones. Neither input is modified.
func (t *ProxyTable) Merge(first *ProxyTable) *ProxyTable {
	out := &ProxyTable{}
	if first != nil {
		out.Providers = append(out.Providers, first.Providers...)
	}
	if t != nil {
		out.Providers = append(out.Providers, t.Providers...)
	}
	return out
}

// LoadProxyTable reads a user's own table:
//
//	{"providers": [
//	  {"name": "my frontend", "note": "the VPS in Frankfurt", "prefixes": ["203.0.113.0/24"]}
//	]}
//
// Unknown fields are rejected, because a misspelled key in a table nobody reads
// back is a silent no-op.
func LoadProxyTable(r io.Reader) (*ProxyTable, error) {
	var doc struct {
		Providers []ProxyProvider `json:"providers"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("cannot read the proxy range table: %w", err)
	}
	table := &ProxyTable{}
	for i, p := range doc.Providers {
		if strings.TrimSpace(p.Name) == "" {
			return nil, fmt.Errorf("provider %d has no name", i+1)
		}
		if len(p.RawPrefixes) == 0 {
			return nil, fmt.Errorf("provider %q lists no prefixes", p.Name)
		}
		for _, raw := range p.RawPrefixes {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("provider %q: %q is not an address range: %w", p.Name, raw, err)
			}
			p.Prefixes = append(p.Prefixes, prefix.Masked())
		}
		table.Providers = append(table.Providers, p)
	}
	if len(table.Providers) == 0 {
		return nil, fmt.Errorf("the proxy range table lists no providers")
	}
	return table, nil
}

// DefaultProxyTable returns the built-in ranges.
//
// These are the published ranges of the proxies a self-hoster actually ends up
// behind, and they are a snapshot: a provider that adds a range tomorrow will
// not be recognised until this table is updated, and --proxy-ranges exists so
// that nobody has to wait for a release.
func DefaultProxyTable() *ProxyTable {
	return &ProxyTable{Providers: []ProxyProvider{
		{
			Name: "Cloudflare",
			Note: "An orange cloud in the Cloudflare dashboard means the record is proxied. Grey it out to publish your own address instead.",
			OriginErrors: "Cloudflare's 521 means the origin refused the connection, 522 means it timed out " +
				"(almost always the origin's firewall dropping the proxy's addresses), 523 means it was unreachable " +
				"and 525 means the TLS handshake with the origin failed.",
			Prefixes: mustPrefixes(
				"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
				"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
				"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
				"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
				"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
				"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
			),
		},
		{
			Name: "Fastly",
			Note: "Fastly serves from its own addresses; the origin is configured in the service's backend settings.",
			Prefixes: mustPrefixes(
				"23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
				"103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
				"146.75.0.0/16", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
				"172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
				"2a04:4e40::/32", "2a04:4e42::/32",
			),
		},
		{
			Name: "Amazon CloudFront",
			Note: "CloudFront's origin is whatever the distribution names; a port probe against the edge says nothing about it.",
			Prefixes: mustPrefixes(
				"13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "18.64.0.0/14",
				"52.46.0.0/18", "52.84.0.0/15", "52.222.128.0/17", "54.182.0.0/16",
				"54.192.0.0/16", "54.230.0.0/16", "54.239.128.0/18", "99.84.0.0/16",
				"143.204.0.0/16", "205.251.192.0/19", "2600:9000::/28",
			),
		},
		{
			Name: "Google Cloud load balancing",
			Note: "Google's global load balancer answers on these addresses; the backend is what has to be reachable, and only from Google's health-check ranges.",
			Prefixes: mustPrefixes(
				"34.96.0.0/20", "34.127.192.0/18", "35.190.0.0/17", "35.191.0.0/16",
				"130.211.0.0/22", "2600:1901::/48",
			),
		},
		{
			Name: "Akamai",
			Note: "Akamai serves from edge addresses; the origin hostname is configured in the property, not in DNS.",
			Prefixes: mustPrefixes(
				"23.32.0.0/11", "23.192.0.0/11", "104.64.0.0/10", "184.24.0.0/13",
				"2a02:26f0::/32", "2600:1400::/24",
			),
		},
	}}
}

func mustPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r).Masked())
	}
	return out
}
