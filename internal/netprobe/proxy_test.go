package netprobe

import (
	"net/netip"
	"strings"
	"testing"
)

func TestDefaultProxyTablePlacesTheProxiesPeopleEndUpBehind(t *testing.T) {
	table := DefaultProxyTable()
	tests := []struct {
		addr string
		want string
	}{
		{addr: "104.21.5.7", want: "Cloudflare"},
		{addr: "172.67.128.1", want: "Cloudflare"},
		{addr: "162.159.0.1", want: "Cloudflare"},
		{addr: "2606:4700:3033::ac43:1234", want: "Cloudflare"},
		{addr: "151.101.1.140", want: "Fastly"},
		{addr: "2a04:4e42::485", want: "Fastly"},
		{addr: "143.204.0.1", want: "Amazon CloudFront"},
		{addr: "35.190.0.1", want: "Google Cloud load balancing"},
		{addr: "23.32.0.1", want: "Akamai"},
		{addr: "2a02:26f0:11a:49f::356e", want: "Akamai"},
	}
	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			got, ok := table.Lookup(netip.MustParseAddr(tc.addr))
			if !ok {
				t.Fatalf("%s was not placed at all", tc.addr)
			}
			if got.Name != tc.want {
				t.Errorf("%s = %q, want %q", tc.addr, got.Name, tc.want)
			}
			if got.Note == "" {
				t.Errorf("%s has no note, and a match without advice is not worth reporting", got.Name)
			}
		})
	}
}

func TestDefaultProxyTableLeavesOrdinaryAddressesAlone(t *testing.T) {
	table := DefaultProxyTable()
	for _, addr := range []string{
		"45.83.12.9", "203.0.113.10", "192.168.1.50", "100.72.4.9",
		"2a02:8071:3d1:1a00::50", "8.8.8.8", "1.1.1.1",
	} {
		if provider, ok := table.Lookup(netip.MustParseAddr(addr)); ok {
			t.Errorf("%s was placed inside %q, and a false positive here rewrites half the report", addr, provider.Name)
		}
	}
}

// 1.1.1.1 and 1.0.0.1 are Cloudflare's resolver, and they sit outside the
// ranges Cloudflare publishes for its proxy. reachdoc's own default
// --compare-resolver is 1.1.1.1, so a table that swallowed it would announce a
// proxy on every run.
//
// The IPv6 resolver 2606:4700:4700::1111 is a different matter: it really is
// inside Cloudflare's published 2606:4700::/32, and calling it Cloudflare is
// the truth. Nobody publishes it as their own AAAA record.
func TestDefaultProxyTableDoesNotClaimTheIPv4ResolverAddresses(t *testing.T) {
	table := DefaultProxyTable()
	for _, addr := range []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9"} {
		if provider, ok := table.Lookup(netip.MustParseAddr(addr)); ok {
			t.Errorf("%s is a resolver address, placed inside %q", addr, provider.Name)
		}
	}
}

func TestLoadProxyTable(t *testing.T) {
	table, err := LoadProxyTable(strings.NewReader(`{
	  "providers": [
	    {"name": "my frontend", "note": "the VPS in Frankfurt", "prefixes": ["203.0.113.0/24", "2001:db8:1::/48"]}
	  ]
	}`))
	if err != nil {
		t.Fatalf("LoadProxyTable: %v", err)
	}
	got, ok := table.Lookup(netip.MustParseAddr("203.0.113.9"))
	if !ok || got.Name != "my frontend" {
		t.Fatalf("lookup = %+v, %v", got, ok)
	}
	if _, ok := table.Lookup(netip.MustParseAddr("2001:db8:1::5")); !ok {
		t.Error("the IPv6 range was not loaded")
	}
}

func TestLoadProxyTableRejectsWhatCannotWork(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "not JSON", body: "providers: []", wantErr: "cannot read"},
		{name: "an unknown field", body: `{"provider": []}`, wantErr: "cannot read"},
		{name: "no providers", body: `{"providers": []}`, wantErr: "lists no providers"},
		{name: "a nameless provider", body: `{"providers":[{"prefixes":["203.0.113.0/24"]}]}`, wantErr: "no name"},
		{name: "no prefixes", body: `{"providers":[{"name":"x"}]}`, wantErr: "lists no prefixes"},
		{name: "a bad prefix", body: `{"providers":[{"name":"x","prefixes":["203.0.113.9"]}]}`, wantErr: "not an address range"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadProxyTable(strings.NewReader(tc.body)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one mentioning %q", err, tc.wantErr)
			}
		})
	}
}

// A host address written as a prefix is accepted the way people write it.
func TestLoadProxyTableMasksWhatItIsGiven(t *testing.T) {
	table, err := LoadProxyTable(strings.NewReader(`{"providers":[{"name":"x","prefixes":["203.0.113.9/24"]}]}`))
	if err != nil {
		t.Fatalf("LoadProxyTable: %v", err)
	}
	if _, ok := table.Lookup(netip.MustParseAddr("203.0.113.1")); !ok {
		t.Error("203.0.113.9/24 has to cover the whole /24")
	}
}

func TestProxyTableMergePutsTheUsersEntriesFirst(t *testing.T) {
	mine, err := LoadProxyTable(strings.NewReader(`{"providers":[{"name":"mine","prefixes":["104.16.0.0/13"]}]}`))
	if err != nil {
		t.Fatalf("LoadProxyTable: %v", err)
	}
	merged := DefaultProxyTable().Merge(mine)

	got, ok := merged.Lookup(netip.MustParseAddr("104.16.0.1"))
	if !ok || got.Name != "mine" {
		t.Errorf("lookup = %+v, want the user's own entry to win", got)
	}
	if _, ok := merged.Lookup(netip.MustParseAddr("151.101.1.140")); !ok {
		t.Error("merging must not lose the built-in table")
	}
}

func TestProxyTableNames(t *testing.T) {
	names := DefaultProxyTable().Names()
	if len(names) < 4 {
		t.Fatalf("names = %v, want the built-in providers", names)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Errorf("names are not sorted: %v", names)
		}
	}
}

func TestNilProxyTableLooksNothingUp(t *testing.T) {
	var table *ProxyTable
	if _, ok := table.Lookup(netip.MustParseAddr("104.21.5.7")); ok {
		t.Error("a nil table cannot place an address")
	}
	if table.Names() != nil {
		t.Error("a nil table names nothing")
	}
}
