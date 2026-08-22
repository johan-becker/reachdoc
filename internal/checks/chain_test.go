package checks

import "testing"

func TestChainOrderIsStable(t *testing.T) {
	want := []string{
		"service",
		"local_listener",
		"local_firewall",
		"host_interfaces",
		"ipv6_firewall",
		"lan_reachability",
		"default_gateway",
		"path_mtu",
		"nat",
		"port_mapping",
		"public_ip",
		"external_port",
		"hairpin_nat",
		"dns",
		"proxied_dns",
		"tls",
		"http",
		"dual_stack",
	}
	chain := Chain()
	if len(chain) != len(want) {
		t.Fatalf("the chain has %d checks, want %d", len(chain), len(want))
	}
	for i, check := range chain {
		if check.ID() != want[i] {
			t.Errorf("check %d is %q, want %q", i, check.ID(), want[i])
		}
	}
}

func TestChainChecksAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, check := range Chain() {
		if check.ID() == "" {
			t.Errorf("a check has no id (title %q)", check.Title())
		}
		if check.Title() == "" {
			t.Errorf("check %q has no title", check.ID())
		}
		if seen[check.ID()] {
			t.Errorf("check id %q appears twice", check.ID())
		}
		seen[check.ID()] = true
	}
}
