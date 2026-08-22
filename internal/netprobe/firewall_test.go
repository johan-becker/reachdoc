package netprobe

import (
	"context"
	"strings"
	"testing"
)

const ufwActiveAllowed = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
8096/tcp                   ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
8096/tcp (v6)              ALLOW IN    Anywhere (v6)
`

const ufwActiveNoRule = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`

const ufwLANOnly = `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
8096                       ALLOW IN    192.168.0.0/16
`

const ufwDenied = `Status: active
Default: allow (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
8096/tcp                   DENY IN     Anywhere
`

const ufwInactive = `Status: inactive
`

func TestParseUFW(t *testing.T) {
	tests := []struct {
		name        string
		text        string
		wantActive  Tristate
		wantAllowed Tristate
		wantDeny    Tristate
	}{
		{"active with a matching rule", ufwActiveAllowed, Yes, Yes, Yes},
		{"active without a rule", ufwActiveNoRule, Yes, No, Yes},
		{"allowed from the LAN only", ufwLANOnly, Yes, Unknown, Yes},
		{"explicit deny", ufwDenied, Yes, No, No},
		{"inactive", ufwInactive, No, Yes, Unknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseUFW(tc.text, 8096, "tcp")
			if got.Active != tc.wantActive {
				t.Errorf("Active = %v, want %v", got.Active, tc.wantActive)
			}
			if got.PortAllowed != tc.wantAllowed {
				t.Errorf("PortAllowed = %v, want %v", got.PortAllowed, tc.wantAllowed)
			}
			if got.DefaultInboundDeny != tc.wantDeny {
				t.Errorf("DefaultInboundDeny = %v, want %v", got.DefaultInboundDeny, tc.wantDeny)
			}
			if got.Summary == "" {
				t.Error("summary is empty")
			}
		})
	}
}

func TestParseUFWServiceProfile(t *testing.T) {
	text := `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
OpenSSH                    ALLOW IN    Anywhere
`
	if got := ParseUFW(text, 22, "tcp"); got.PortAllowed != Yes {
		t.Fatalf("PortAllowed = %v, want the OpenSSH profile to cover 22/tcp", got.PortAllowed)
	}
	if got := ParseUFW(text, 8096, "tcp"); got.PortAllowed != No {
		t.Fatalf("PortAllowed = %v, want 8096 to remain blocked", got.PortAllowed)
	}
}

const firewalldListAll = `public (active)
  target: default
  icmp-block-inversion: no
  interfaces: enp3s0
  sources:
  services: dhcpv6-client ssh
  ports: 8096/tcp 32400/tcp
  protocols:
  forward: yes
  masquerade: no
  forward-ports:
  source-ports:
  icmp-blocks:
  rich rules:
`

// firewalldListAllZones is "firewall-cmd --list-all-zones" on a host where
// NetworkManager put the wired interface in the "home" zone while the default
// zone is still "public". The port is open; it is open in the other zone.
const firewalldListAllZones = `home (active)
  target: default
  interfaces: enp3s0
  sources:
  services: dhcpv6-client mdns ssh
  ports: 8096/tcp
  protocols:
  rich rules:

public
  target: default
  interfaces:
  sources:
  services: dhcpv6-client ssh
  ports:
  protocols:
  rich rules:

work
  target: default
  interfaces:
  sources:
  services: ssh
  ports:
  protocols:
  rich rules:
`

func TestParseFirewalld(t *testing.T) {
	got := ParseFirewalld("running\n", firewalldListAll, 8096, "tcp")
	if got.Active != Yes || got.PortAllowed != Yes {
		t.Fatalf("got %+v, want an active firewalld that allows the port", got)
	}
	if !strings.Contains(got.Summary, "public") {
		t.Errorf("summary %q should name the zone", got.Summary)
	}

	got = ParseFirewalld("running\n", firewalldListAll, 22, "tcp")
	if got.PortAllowed != Yes {
		t.Fatalf("got %+v, want the ssh service to cover port 22", got)
	}

	got = ParseFirewalld("not running\n", "FirewallD is not running\n", 8096, "tcp")
	if got.Active != No || got.PortAllowed != Yes {
		t.Fatalf("got %+v, want a stopped firewalld to block nothing", got)
	}
}

// A port opened in the zone the interface is actually bound to is open, even
// when the default zone knows nothing about it.
func TestParseFirewalldReadsEveryActiveZone(t *testing.T) {
	got := ParseFirewalld("running\n", firewalldListAllZones, 8096, "tcp")
	if got.PortAllowed != Yes {
		t.Fatalf("got %+v, want the port allowed by the zone enp3s0 is in", got)
	}
	if !strings.Contains(got.Summary, "home") {
		t.Errorf("summary %q should name the zone that allows it", got.Summary)
	}

	got = ParseFirewalld("running\n", firewalldListAllZones, 8443, "tcp")
	if got.PortAllowed != No || got.DefaultInboundDeny != Yes {
		t.Fatalf("got %+v, want a port no zone mentions to be reported as blocked", got)
	}
	if !strings.Contains(got.Summary, "home") {
		t.Errorf("summary %q should name the active zone it read", got.Summary)
	}
}

// When only the default zone could be read, "no rule for this port" is a guess
// about the zones that were not read, so it degrades to a warning.
func TestParseFirewalldSingleZoneIsNotConclusive(t *testing.T) {
	got := ParseFirewalld("running\n", firewalldListAll, 8443, "tcp")
	if got.PortAllowed != Unknown {
		t.Fatalf("got %+v, want unknown when only one zone was readable", got)
	}
	if len(got.Notes) == 0 || !strings.Contains(strings.Join(got.Notes, " "), "--list-all-zones") {
		t.Errorf("notes %v should say how to read every zone", got.Notes)
	}
}

// A full zone listing where nothing is bound to an interface cannot say which
// zone governs the port, and the built-in "trusted" zone accepts everything --
// so judging on all of them would report every port as open.
func TestParseFirewalldWithNoActiveZoneIsUnknown(t *testing.T) {
	listing := `public
  target: default
  interfaces:
  services: ssh
  ports:

trusted
  target: ACCEPT
  interfaces:
  services:
  ports:
`
	got := ParseFirewalld("running\n", listing, 8096, "tcp")
	if got.PortAllowed != Unknown {
		t.Fatalf("got %+v, want unknown when no zone is bound to an interface", got)
	}
	if len(got.Notes) == 0 || !strings.Contains(strings.Join(got.Notes, " "), "--get-active-zones") {
		t.Errorf("notes %v should say how to find the zone in use", got.Notes)
	}
}

func TestSystemFirewallReadsEveryFirewalldZone(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"firewall-cmd": "/usr/bin/firewall-cmd"},
		out: map[string][]byte{
			"firewall-cmd --state":          []byte("running\n"),
			"firewall-cmd --list-all-zones": []byte(firewalldListAllZones),
			// The default zone, which is the only thing --list-all shows, has
			// no rule for the port: reading that alone is the bug.
			"firewall-cmd --list-all": []byte("public (active)\n  target: default\n  interfaces:\n  services: ssh\n  ports:\n"),
		},
	}
	fw := &SystemFirewall{GOOS: "linux", Cmd: cmd}
	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].PortAllowed != Yes {
		t.Fatalf("got %+v, want the port allowed by the non-default zone", got)
	}
}

const nftRuleset = `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif "lo" accept
		tcp dport 22 accept
		tcp dport { 80, 443 } accept
		tcp dport 9000-9100 accept
		tcp dport 8096 drop
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

func TestParseNFTables(t *testing.T) {
	tests := []struct {
		port int
		want Tristate
		why  string
	}{
		{22, Yes, "explicitly accepted"},
		{443, Yes, "accepted through a set"},
		{9050, Yes, "accepted through a range"},
		{8096, No, "explicitly dropped"},
		{5000, No, "not mentioned, and the chain policy is drop"},
	}
	for _, tc := range tests {
		got := ParseNFTables(nftRuleset, tc.port, "tcp")
		if got.PortAllowed != tc.want {
			t.Errorf("port %d: PortAllowed = %v, want %v (%s)", tc.port, got.PortAllowed, tc.want, tc.why)
		}
		if got.DefaultInboundDeny != Yes {
			t.Errorf("port %d: DefaultInboundDeny = %v, want yes", tc.port, got.DefaultInboundDeny)
		}
	}
}

func TestParseNFTablesEmptyAndDenied(t *testing.T) {
	if got := ParseNFTables("", 8096, "tcp"); got.PortAllowed != Yes || got.Active != No {
		t.Errorf("empty ruleset: got %+v, want inactive and not blocking", got)
	}
	if got := ParseNFTables("Error: Operation not permitted", 8096, "tcp"); got.PortAllowed != Unknown {
		t.Errorf("unreadable ruleset: got %+v, want unknown", got)
	}
	accept := `table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}
}
`
	if got := ParseNFTables(accept, 8096, "tcp"); got.PortAllowed != Yes || got.DefaultInboundDeny != No {
		t.Errorf("policy accept: got %+v, want the port treated as open", got)
	}
}

const iptablesSave = `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 8096 -j REJECT --reject-with icmp-port-unreachable
`

func TestParseIPTables(t *testing.T) {
	tests := []struct {
		port int
		want Tristate
	}{
		{22, Yes},
		{443, Yes},
		{8096, No},
		{5000, No},
	}
	for _, tc := range tests {
		got := ParseIPTables(iptablesSave, tc.port, "tcp")
		if got.PortAllowed != tc.want {
			t.Errorf("port %d: PortAllowed = %v, want %v", tc.port, got.PortAllowed, tc.want)
		}
	}
	if got := ParseIPTables("iptables: Permission denied (you must be root)", 22, "tcp"); got.PortAllowed != Unknown {
		t.Errorf("unreadable ruleset: got %+v, want unknown", got)
	}
	accept := "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n"
	if got := ParseIPTables(accept, 8096, "tcp"); got.PortAllowed != Yes {
		t.Errorf("policy accept: got %+v, want the port treated as open", got)
	}
}

// iptablesUFW is "iptables -S" on an Ubuntu host with "ufw allow 8096/tcp".
// The INPUT policy is DROP and every accept rule lives in a ufw chain, which
// is how every mainstream front end writes a ruleset.
const iptablesUFW = `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N ufw-before-input
-N ufw-user-input
-N ufw-after-input
-A INPUT -j ufw-before-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 8096 -j ACCEPT
-A ufw-user-input -p udp -m udp --dport 8096 -j ACCEPT
-A ufw-before-input -j ufw-after-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j DROP
`

func TestParseIPTablesFollowsUserChains(t *testing.T) {
	tests := []struct {
		port int
		want Tristate
		why  string
	}{
		{8096, Yes, "accepted in ufw-user-input, two jumps below INPUT"},
		{22, Yes, "accepted in ufw-user-input"},
		{445, No, "dropped in ufw-after-input"},
		{9000, No, "no chain accepts it and the INPUT policy is DROP"},
	}
	for _, tc := range tests {
		got := ParseIPTables(iptablesUFW, tc.port, "tcp")
		if got.PortAllowed != tc.want {
			t.Errorf("port %d: PortAllowed = %v, want %v (%s)\nsummary: %s",
				tc.port, got.PortAllowed, tc.want, tc.why, got.Summary)
		}
	}
}

// A jump to a target reachdoc cannot follow leaves the answer unknown rather
// than turning "the policy is DROP" into a confident verdict.
func TestParseIPTablesUnknownTargetIsNotAVerdict(t *testing.T) {
	ruleset := "-P INPUT DROP\n-A INPUT -j SOMETHING-ELSE\n"
	got := ParseIPTables(ruleset, 8096, "tcp")
	if got.PortAllowed != Unknown {
		t.Fatalf("got %+v, want unknown when a jump could not be followed", got)
	}
}

func TestParseIPTablesLoopbackAcceptIsNotAnOpenPort(t *testing.T) {
	ruleset := "-P INPUT DROP\n-A INPUT -i lo -p tcp -j ACCEPT\n"
	if got := ParseIPTables(ruleset, 8096, "tcp"); got.PortAllowed != No {
		t.Fatalf("got %+v, want a loopback-only accept not to open the port", got)
	}
}

// nftCounters is what "nft list ruleset" prints once the counters have moved:
// bare numbers that are packet and byte totals, not ports.
const nftCounters = `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 counter packets 12 bytes 8096 accept
		tcp dport 25 counter packets 3 bytes 180 drop
	}
}
`

func TestParseNFTablesIgnoresCounters(t *testing.T) {
	if got := ParseNFTables(nftCounters, 8096, "tcp"); got.PortAllowed != No {
		t.Errorf("got %+v, want the byte counter 8096 not to be read as a port", got)
	}
	if got := ParseNFTables(nftCounters, 180, "tcp"); got.PortAllowed != No {
		t.Errorf("got %+v, want the byte counter 180 not to be read as a port", got)
	}
	if got := ParseNFTables(nftCounters, 22, "tcp"); got.PortAllowed != Yes {
		t.Errorf("got %+v, want the counted rule for 22 still to be read", got)
	}
}

func TestParseNFTablesNegatedPort(t *testing.T) {
	ruleset := `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport != 22 accept
	}
}
`
	if got := ParseNFTables(ruleset, 8096, "tcp"); got.PortAllowed != Yes {
		t.Errorf("got %+v, want everything but 22 accepted", got)
	}
	if got := ParseNFTables(ruleset, 22, "tcp"); got.PortAllowed != No {
		t.Errorf("got %+v, want 22 itself left to the drop policy", got)
	}
}

// nftFirewalld is how firewalld writes its ruleset: the base chain jumps into
// per-zone chains and ends in an unconditional reject.
const nftFirewalld = `table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state established,related accept
		iifname "lo" accept
		jump filter_INPUT_ZONES
		reject with icmpx admin-prohibited
	}
	chain filter_INPUT_ZONES {
		iifname "enp3s0" goto filter_IN_home
		goto filter_IN_public
	}
	chain filter_IN_home {
		jump filter_IN_home_allow
	}
	chain filter_IN_home_allow {
		tcp dport 8096 ct state { new, untracked } accept
		tcp dport 22 ct state { new, untracked } accept
	}
	chain filter_IN_public {
		jump filter_IN_public_allow
	}
	chain filter_IN_public_allow {
		tcp dport 22 ct state { new, untracked } accept
	}
}
`

func TestParseNFTablesFollowsJumps(t *testing.T) {
	if got := ParseNFTables(nftFirewalld, 8096, "tcp"); got.PortAllowed != Yes {
		t.Errorf("got %+v, want the port accepted three jumps below the input hook", got)
	}
	// The base chain ends in an unconditional reject, so "policy accept" does
	// not make an unlisted port reachable.
	got := ParseNFTables(nftFirewalld, 9000, "tcp")
	if got.PortAllowed != No || got.DefaultInboundDeny != Yes {
		t.Errorf("got %+v, want the catch-all reject to count as a default deny", got)
	}
}

func TestParseNFTablesUnreadableJumpIsNotAVerdict(t *testing.T) {
	ruleset := `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		jump somewhere_else
	}
}
`
	if got := ParseNFTables(ruleset, 8096, "tcp"); got.PortAllowed != Unknown {
		t.Fatalf("got %+v, want unknown when a jump target is missing", got)
	}
}

const ufwLimitSSH = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     LIMIT IN    Anywhere
22/tcp (v6)                LIMIT IN    Anywhere (v6)
`

// "ufw limit 22/tcp" is the recommended way to expose SSH; reading it as no
// rule at all closes a port that is open.
func TestParseUFWLimitAllowsThePort(t *testing.T) {
	got := ParseUFW(ufwLimitSSH, 22, "tcp")
	if got.PortAllowed != Yes {
		t.Fatalf("got %+v, want a LIMIT rule to allow the port", got)
	}
	if len(got.Notes) == 0 || !strings.Contains(strings.Join(got.Notes, " "), "LIMIT") {
		t.Errorf("notes %v should explain that new connections are rate-limited", got.Notes)
	}
	if got := ParseUFW(ufwLimitSSH, 8096, "tcp"); got.PortAllowed != No {
		t.Errorf("got %+v, want an unmentioned port still to be blocked", got)
	}
}

func TestParseUFWUnknownActionIsNotSilence(t *testing.T) {
	text := `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
8096/tcp                   THROTTLE IN Anywhere
`
	if got := ParseUFW(text, 8096, "tcp"); got.PortAllowed != Unknown {
		t.Fatalf("got %+v, want an unrecognised action to degrade to unknown", got)
	}
}

func TestParsePF(t *testing.T) {
	enabled := "Status: Enabled for 4 days 02:11:55           Debug: Urgent\n"
	disabled := "Status: Disabled                              Debug: Urgent\n"
	rules := `scrub-anchor "com.apple/*" all fragment reassemble
block drop in all
pass in proto tcp from any to any port = 22 flags S/SA keep state
block drop in proto tcp from any to any port = 8096
`
	if got := ParsePF(disabled, "", 8096, "tcp"); got.Active != No || got.PortAllowed != Yes {
		t.Errorf("disabled pf: got %+v", got)
	}
	if got := ParsePF(enabled, rules, 22, "tcp"); got.PortAllowed != Yes {
		t.Errorf("passed port: got %+v", got)
	}
	if got := ParsePF(enabled, rules, 8096, "tcp"); got.PortAllowed != No {
		t.Errorf("blocked port: got %+v", got)
	}
	if got := ParsePF(enabled, "block drop in all\n", 8096, "tcp"); got.PortAllowed != No {
		t.Errorf("default deny: got %+v", got)
	}
	if got := ParsePF("pfctl: Operation not permitted", "", 8096, "tcp"); got.PortAllowed != Unknown {
		t.Errorf("unreadable: got %+v", got)
	}
	permissive := ParsePF(enabled, "scrub-anchor \"com.apple/*\" all fragment reassemble\n", 8096, "tcp")
	if permissive.PortAllowed != Unknown || len(permissive.Notes) == 0 {
		t.Errorf("macOS default ruleset: got %+v, want unknown with an explanatory note", permissive)
	}
}

// A port number that is a prefix of the port in a rule is a different port.
// 80/8096, 22/2222 and 443/4433 are everyday pairs.
func TestParsePFMatchesPortsExactly(t *testing.T) {
	enabled := "Status: Enabled for 4 days 02:11:55           Debug: Urgent\n"
	rules := `block drop in all
pass in proto tcp from any to any port = 8096 flags S/SA keep state
block drop in quick proto tcp from any to any port = 2222
`
	for _, port := range []int{80, 809, 8, 22, 222} {
		got := ParsePF(enabled, rules, port, "tcp")
		if got.PortAllowed != No {
			t.Errorf("port %d: got %+v, want the catch-all block to decide it", port, got)
		}
	}
	if got := ParsePF(enabled, rules, 8096, "tcp"); got.PortAllowed != Yes {
		t.Errorf("port 8096: got %+v, want the pass rule to be found", got)
	}
	if got := ParsePF(enabled, rules, 2222, "tcp"); got.PortAllowed != No {
		t.Errorf("port 2222: got %+v, want the block rule to be found", got)
	}
}

func TestParsePFPortOperands(t *testing.T) {
	enabled := "Status: Enabled\n"
	tests := []struct {
		rule string
		port int
		want Tristate
	}{
		{"pass in proto tcp from any to any port 2000:3000", 2500, Yes},
		{"pass in proto tcp from any to any port 2000:3000", 3001, No},
		{"pass in proto tcp from any to any port != 22", 8096, Yes},
		{"pass in proto tcp from any to any port > 1024", 8096, Yes},
		{"pass in proto tcp from any to any port > 1024", 80, No},
		{"pass in proto tcp from any port = 8096 to any port = 443", 8096, No},
		{"pass in proto tcp from any port = 8096 to any port = 443", 443, Yes},
	}
	for _, tc := range tests {
		got := ParsePF(enabled, "block drop in all\n"+tc.rule+"\n", tc.port, "tcp")
		if got.PortAllowed != tc.want {
			t.Errorf("%q with port %d: PortAllowed = %v, want %v", tc.rule, tc.port, got.PortAllowed, tc.want)
		}
	}
}

func TestParseMacAppFirewall(t *testing.T) {
	on := ParseMacAppFirewall("Firewall is enabled. (State = 1)\n")
	if on.Active != Yes || on.PortAllowed != Unknown || len(on.Notes) == 0 {
		t.Errorf("enabled: got %+v", on)
	}
	off := ParseMacAppFirewall("Firewall is disabled. (State = 0)\n")
	if off.Active != No || off.PortAllowed != Yes {
		t.Errorf("disabled: got %+v", off)
	}
	unknown := ParseMacAppFirewall("")
	if unknown.PortAllowed != Unknown {
		t.Errorf("empty: got %+v", unknown)
	}
}

const netshAllProfiles = `
Domain Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Firewall Policy                       BlockInbound,AllowOutbound

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
`

func TestParseWindowsFirewall(t *testing.T) {
	got := ParseWindowsFirewall(netshAllProfiles)
	if got.Active != Yes || got.DefaultInboundDeny != Yes || got.PortAllowed != Unknown {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got.Summary, "Private") || !strings.Contains(got.Summary, "Public") {
		t.Errorf("summary %q should name the profiles that are on", got.Summary)
	}
	allOff := strings.ReplaceAll(netshAllProfiles, "ON", "OFF")
	if got := ParseWindowsFirewall(allOff); got.Active != No || got.PortAllowed != Yes {
		t.Errorf("all profiles off: got %+v", got)
	}
}

func TestPortMatches(t *testing.T) {
	tests := []struct {
		spec  string
		port  int
		proto string
		want  bool
	}{
		{"8096", 8096, "tcp", true},
		{"8096/tcp", 8096, "tcp", true},
		{"8096/udp", 8096, "tcp", false},
		{"8000:9000/tcp", 8096, "tcp", true},
		{"8000:9000/tcp", 9001, "tcp", false},
		{"9000-9100", 9050, "tcp", true},
		{"9000-9100", 8999, "tcp", false},
		{"", 8096, "tcp", false},
		{"nonsense", 8096, "tcp", false},
		{"80,443", 443, "tcp", false},
	}
	for _, tc := range tests {
		if got := PortMatches(tc.spec, tc.port, tc.proto); got != tc.want {
			t.Errorf("PortMatches(%q, %d, %q) = %v, want %v", tc.spec, tc.port, tc.proto, got, tc.want)
		}
	}
}

func TestSystemFirewallLinux(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"ufw": "/usr/sbin/ufw", "nft": "/usr/sbin/nft"},
		out: map[string][]byte{
			"ufw status verbose": []byte(ufwActiveNoRule),
			"nft list ruleset":   []byte(nftRuleset),
		},
	}
	fw := &SystemFirewall{GOOS: "linux", Cmd: cmd}
	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d statuses, want one per detected tool", len(got))
	}
	if got[0].Tool != "ufw" || got[0].PortAllowed != No {
		t.Errorf("ufw status = %+v", got[0])
	}
	if got[1].Tool != "nftables" || got[1].PortAllowed != No {
		t.Errorf("nftables status = %+v", got[1])
	}
}

func TestSystemFirewallNothingInstalled(t *testing.T) {
	fw := &SystemFirewall{GOOS: "linux", Cmd: &stubCommander{}}
	if _, err := fw.Inspect(context.Background(), 8096, "tcp"); err == nil {
		t.Fatal("expected an error when no firewall tool is present")
	}
	fw = &SystemFirewall{GOOS: "plan9", Cmd: &stubCommander{}}
	if _, err := fw.Inspect(context.Background(), 8096, "tcp"); err == nil {
		t.Fatal("expected an error on an unsupported platform")
	}
}

func TestSystemFirewallDarwin(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{
			"pfctl": "/sbin/pfctl",
			"/usr/libexec/ApplicationFirewall/socketfilterfw": "/usr/libexec/ApplicationFirewall/socketfilterfw",
		},
		out: map[string][]byte{
			"pfctl -s info": []byte("Status: Enabled for 4 days 02:11:55\n"),
			"/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate": []byte("Firewall is enabled. (State = 1)\n"),
		},
	}
	fw := &SystemFirewall{GOOS: "darwin", Cmd: cmd}
	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0].Tool != "pf" || got[1].Tool != "macos-application-firewall" {
		t.Fatalf("got %+v", got)
	}
}

// A Linux host keeps two rulesets, and the IPv6 one is routinely the
// forgotten half. Reading it as a separate status with its own family is what
// stops an open IPv4 policy from standing in for a closed IPv6 one.
func TestSystemFirewallReadsBothIPTablesRulesets(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"},
		out: map[string][]byte{
			"iptables -S":  []byte("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"),
			"ip6tables -S": []byte("-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"),
		},
	}
	fw := &SystemFirewall{GOOS: "linux", Cmd: cmd}

	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d statuses, want one per ruleset: %+v", len(got), got)
	}
	if got[0].Tool != "iptables" || got[0].Family != FamilyIPv4 || got[0].PortAllowed != Yes {
		t.Errorf("iptables status = %+v", got[0])
	}
	if got[1].Tool != "ip6tables" || got[1].Family != FamilyIPv6 || got[1].PortAllowed != No {
		t.Errorf("ip6tables status = %+v", got[1])
	}
	if strings.Contains(got[1].Summary, "iptables INPUT") {
		t.Errorf("the IPv6 summary still names the IPv4 tool: %q", got[1].Summary)
	}
	if !strings.Contains(got[1].Summary, "ip6tables") {
		t.Errorf("the IPv6 summary does not name ip6tables: %q", got[1].Summary)
	}
}

// ufw, firewalld, pf and the Windows firewall each hold one ruleset covering
// both families, and their verdicts have to answer for both.
func TestFirewallStatusesDefaultToCoveringBothFamilies(t *testing.T) {
	st := ParseUFW(ufwActiveAllowed, 8096, "tcp")
	if st.Family != FamilyBoth {
		t.Errorf("ufw family = %q, want both", st.Family)
	}
	if !st.Family.Covers(FamilyIPv4) || !st.Family.Covers(FamilyIPv6) {
		t.Error("a ufw verdict has to answer for both families")
	}
}

// nftMixedFamilies is what "nft list ruleset" prints on any host using
// iptables-nft: a table per family, side by side, with different rules in
// each. Reading them as one ruleset is how an IPv4 accept comes to answer a
// question about IPv6.
const nftMixedFamilies = `table ip filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 8096 accept
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority filter; policy drop;
	}
}
`

func TestParseNFTablesByFamilyKeepsTheTwoTablesApart(t *testing.T) {
	got := ParseNFTablesByFamily(nftMixedFamilies, 8096, "tcp")
	if len(got) != 2 {
		t.Fatalf("got %d verdicts, want one per family: %+v", len(got), got)
	}

	v4, v6 := got[0], got[1]
	if v4.Family != FamilyIPv4 || v4.PortAllowed != Yes {
		t.Errorf("IPv4 verdict = %+v, want the accept in table ip filter", v4)
	}
	if v6.Family != FamilyIPv6 || v6.PortAllowed != No {
		t.Errorf("IPv6 verdict = %+v, want the drop policy of table ip6 filter", v6)
	}
	if v6.Family.Covers(FamilyIPv4) || v4.Family.Covers(FamilyIPv6) {
		t.Error("a family-specific nftables verdict must not answer for the other family")
	}
}

// An explicit drop in one family used to be invisible in both, because the
// walk shared its allowed and dropped flags across every table.
func TestParseNFTablesByFamilyDoesNotShareAWalkBetweenFamilies(t *testing.T) {
	ruleset := `table ip filter {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 8096 accept
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 8096 drop
	}
}
`
	got := ParseNFTablesByFamily(ruleset, 8096, "tcp")
	if len(got) != 2 {
		t.Fatalf("got %d verdicts, want one per family: %+v", len(got), got)
	}
	if got[0].PortAllowed != Yes {
		t.Errorf("IPv4 verdict = %+v, want allowed", got[0])
	}
	if got[1].PortAllowed != No {
		t.Errorf("IPv6 verdict = %+v, want the ip6 drop rule to decide it", got[1])
	}
}

// A ruleset written in the inet family covers both at once, so there is only
// one answer to give and only one verdict to give it in.
func TestParseNFTablesByFamilyLeavesAnInetRulesetWhole(t *testing.T) {
	got := ParseNFTablesByFamily(nftRuleset, 22, "tcp")
	if len(got) != 1 {
		t.Fatalf("got %d verdicts, want one: %+v", len(got), got)
	}
	if got[0].Family != FamilyBoth {
		t.Errorf("family = %q, want both", got[0].Family)
	}
	if !got[0].Family.Covers(FamilyIPv4) || !got[0].Family.Covers(FamilyIPv6) {
		t.Error("an inet ruleset answers for both families")
	}
}

// The single-verdict form has to be safe for a caller that wants one answer:
// the family that denies the port decides, because the port is only reachable
// where the ruleset lets it in.
func TestParseNFTablesTakesTheStrictestFamily(t *testing.T) {
	got := ParseNFTables(nftMixedFamilies, 8096, "tcp")
	if got.PortAllowed != No {
		t.Errorf("got %+v, want the IPv6 drop to decide the combined verdict", got)
	}
	if got.Family != FamilyBoth {
		t.Errorf("family = %q, want both for a combined verdict", got.Family)
	}
}

// The two checks read the same Inspect output through a family filter, so a
// mixed ruleset has to reach them as two statuses rather than one.
func TestSystemFirewallReportsBothNFTablesFamilies(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"nft": "/usr/sbin/nft"},
		out:   map[string][]byte{"nft list ruleset": []byte(nftMixedFamilies)},
	}
	fw := &SystemFirewall{GOOS: "linux", Cmd: cmd}

	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d statuses, want one per family: %+v", len(got), got)
	}
	var v4, v6 []FirewallStatus
	for _, st := range got {
		if st.Family.Covers(FamilyIPv4) {
			v4 = append(v4, st)
		}
		if st.Family.Covers(FamilyIPv6) {
			v6 = append(v6, st)
		}
	}
	if len(v4) != 1 || v4[0].PortAllowed != Yes {
		t.Errorf("the IPv4 step sees %+v, want one allowing verdict", v4)
	}
	if len(v6) != 1 || v6[0].PortAllowed != No {
		t.Errorf("the IPv6 step sees %+v, want one blocking verdict", v6)
	}
}
