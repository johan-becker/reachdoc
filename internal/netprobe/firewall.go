package netprobe

import (
	"bufio"
	"context"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

// SystemFirewall inspects whichever local firewalls exist on the host.
//
// Reading firewall state usually needs root, and on some systems it is simply
// not readable. That is expected: every parser returns what it could learn and
// leaves the rest Unknown, and the check downgrades to a warning rather than
// inventing a verdict.
type SystemFirewall struct {
	Cmd  Commander
	GOOS string
}

// NewSystemFirewall returns a FirewallInspector for the current host.
func NewSystemFirewall(cmd Commander) *SystemFirewall {
	return &SystemFirewall{Cmd: cmd, GOOS: runtime.GOOS}
}

func (s *SystemFirewall) Inspect(ctx context.Context, port int, proto string) ([]FirewallStatus, error) {
	if s.Cmd == nil {
		return nil, ErrNotSupported
	}
	goos := s.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	var out []FirewallStatus
	run := func(name string, args ...string) (string, bool) {
		if _, err := s.Cmd.LookPath(name); err != nil {
			return "", false
		}
		data, err := s.Cmd.Run(ctx, name, args...)
		text := string(data)
		if err != nil && strings.TrimSpace(text) == "" {
			return err.Error(), true
		}
		return text, true
	}

	switch goos {
	case "linux":
		if text, ok := run("ufw", "status", "verbose"); ok {
			out = append(out, ParseUFW(text, port, proto))
		}
		if text, ok := run("firewall-cmd", "--list-all-zones"); ok {
			// --list-all shows only the default zone, and the interface that
			// serves the target is often bound to another one.
			if strings.TrimSpace(text) == "" {
				text, _ = run("firewall-cmd", "--list-all")
			}
			state, _ := run("firewall-cmd", "--state")
			out = append(out, ParseFirewalld(state, text, port, proto))
		}
		if text, ok := run("nft", "list", "ruleset"); ok {
			// One verdict per family: "nft list ruleset" prints "table ip
			// filter" and "table ip6 filter" side by side on every host using
			// iptables-nft, and folding them together lets an IPv4 accept
			// stand in for an IPv6 drop.
			out = append(out, ParseNFTablesByFamily(text, port, proto)...)
		}
		if text, ok := run("iptables", "-S"); ok {
			st := ParseIPTables(text, port, proto)
			st.Family = FamilyIPv4
			out = append(out, st)
		}
		if text, ok := run("ip6tables", "-S"); ok {
			// A separate ruleset with its own policy. A host whose IPv4 rules
			// were written by hand and whose IPv6 rules were never written at
			// all is the ordinary case, and the two verdicts have to stay
			// apart or the open family hides the closed one.
			st := ParseIPTables(text, port, proto)
			st.Tool = "ip6tables"
			st.Family = FamilyIPv6
			st.Summary = strings.ReplaceAll(st.Summary, "iptables", "ip6tables")
			out = append(out, st)
		}
	case "darwin", "freebsd", "openbsd", "netbsd":
		if info, ok := run("pfctl", "-s", "info"); ok {
			rules, _ := run("pfctl", "-s", "rules")
			out = append(out, ParsePF(info, rules, port, proto))
		}
		if goos == "darwin" {
			if text, ok := run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"); ok {
				out = append(out, ParseMacAppFirewall(text))
			}
		}
	case "windows":
		if text, ok := run("netsh", "advfirewall", "show", "allprofiles"); ok {
			out = append(out, ParseWindowsFirewall(text))
		}
	default:
		return nil, ErrNotSupported
	}

	if len(out) == 0 {
		return nil, ErrNotSupported
	}
	return out, nil
}

// PortMatches reports whether a firewall port specification covers port/proto.
// It understands "8096", "8096/tcp", "8000:9000/tcp" (firewalld, ufw) and
// "8000-9000" (nftables).
func PortMatches(spec string, port int, proto string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return false
	}
	if p, rest, ok := strings.Cut(spec, "/"); ok {
		if !strings.EqualFold(rest, proto) {
			return false
		}
		spec = p
	}
	sep := ""
	switch {
	case strings.Contains(spec, ":"):
		sep = ":"
	case strings.Contains(spec, "-"):
		sep = "-"
	}
	if sep != "" {
		lo, hi, _ := strings.Cut(spec, sep)
		l, err1 := strconv.Atoi(strings.TrimSpace(lo))
		h, err2 := strconv.Atoi(strings.TrimSpace(hi))
		return err1 == nil && err2 == nil && port >= l && port <= h
	}
	n, err := strconv.Atoi(spec)
	return err == nil && n == port
}

// wellKnownServices maps the service names firewalld and ufw application
// profiles use to their ports, for the handful that matter to self-hosters.
var wellKnownServices = map[string][]string{
	"ssh":        {"22/tcp"},
	"openssh":    {"22/tcp"},
	"http":       {"80/tcp"},
	"https":      {"443/tcp"},
	"nginx full": {"80/tcp", "443/tcp"},
	"apache":     {"80/tcp"},
	"samba":      {"445/tcp", "139/tcp"},
	"dns":        {"53/tcp"},
	"mdns":       {"5353/udp"},
}

func serviceCovers(name string, port int, proto string) bool {
	for _, spec := range wellKnownServices[strings.ToLower(strings.TrimSpace(name))] {
		if PortMatches(spec, port, proto) {
			return true
		}
	}
	return false
}

// ParseUFW reads "ufw status verbose".
func ParseUFW(text string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "ufw", Present: true}
	var allowedAnywhere, allowedRestricted bool
	var restrictions []string
	var denied, rateLimited, unknownAction, inRules bool

	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		lower := strings.ToLower(line)
		if strings.HasPrefix(line, "To") && strings.Contains(line, "Action") {
			inRules = true
			continue
		}
		switch {
		case strings.HasPrefix(lower, "status:"):
			// "inactive" contains "active", so test for it first.
			if strings.Contains(lower, "inactive") {
				st.Active = No
			} else if strings.Contains(lower, "active") {
				st.Active = Yes
			}
			continue
		case strings.HasPrefix(lower, "default:"):
			if strings.Contains(lower, "deny (incoming)") || strings.Contains(lower, "reject (incoming)") {
				st.DefaultInboundDeny = Yes
			} else if strings.Contains(lower, "allow (incoming)") {
				st.DefaultInboundDeny = No
			}
			continue
		}
		// Rule lines look like:
		//   8096/tcp                   ALLOW IN    Anywhere
		//   8096                       ALLOW IN    192.168.0.0/16
		//   22/tcp (v6)                ALLOW IN    Anywhere (v6)
		//   22/tcp                     LIMIT IN    Anywhere
		idx, action := ufwAction(line)
		if idx <= 0 {
			// A rule whose action reachdoc does not recognise must not be
			// dropped silently: with the usual "deny (incoming)" default that
			// would turn an open port into a confident "no rule for it".
			if inRules && line != "" && !strings.HasPrefix(line, "--") {
				if first := strings.Fields(line)[0]; PortMatches(first, port, proto) || serviceCovers(first, port, proto) {
					unknownAction = true
				}
			}
			continue
		}
		target := strings.TrimSpace(line[:idx])
		target = strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(target, "(v6)")), " ")
		rest := strings.TrimSpace(line[idx:])
		if !strings.Contains(rest, "IN") {
			continue // outbound rule
		}
		source := strings.TrimSpace(strings.TrimPrefix(rest, action+" IN"))
		source = strings.TrimSpace(strings.TrimSuffix(source, "(v6)"))

		if !PortMatches(target, port, proto) && !serviceCovers(target, port, proto) {
			continue
		}
		if action == "DENY" || action == "REJECT" {
			denied = true
			continue
		}
		// LIMIT lets the port through and rate-limits repeated new connections
		// from one address; "ufw limit 22/tcp" is the standard way to expose
		// SSH, and reading it as "no rule" closes a port that is open.
		if action == "LIMIT" {
			rateLimited = true
		}
		if source == "" || strings.EqualFold(source, "Anywhere") {
			allowedAnywhere = true
		} else {
			allowedRestricted = true
			restrictions = append(restrictions, source)
		}
	}

	switch {
	case st.Active == No:
		st.PortAllowed = Yes
		st.Summary = "ufw is installed but inactive, so it is not blocking anything."
	case denied && !allowedAnywhere:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("ufw is active and has an explicit deny rule covering %d/%s.", port, proto)
	case allowedAnywhere:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("ufw is active and allows %d/%s from anywhere.", port, proto)
		if rateLimited {
			st.Notes = append(st.Notes, fmt.Sprintf("The rule is a LIMIT rule: ufw allows %d/%s but drops connections from an address that opens six or more in thirty seconds.", port, proto))
		}
	case allowedRestricted:
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("ufw allows %d/%s only from %s.", port, proto, strings.Join(restrictions, ", "))
		st.Notes = append(st.Notes, "Clients outside those source ranges are still blocked, which includes everyone on the public internet.")
	case unknownAction:
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("ufw has a rule for %d/%s whose action reachdoc does not recognise.", port, proto)
		st.Notes = append(st.Notes, "Read the rule yourself with: sudo ufw status verbose")
	case st.DefaultInboundDeny == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("ufw is active, denies incoming traffic by default, and has no rule for %d/%s.", port, proto)
	case st.Active == Unknown:
		st.PortAllowed = Unknown
		st.Summary = "ufw state could not be read (this usually needs root)."
	default:
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("ufw is active but no rule mentions %d/%s.", port, proto)
	}
	return st
}

// ufwAction finds the first known action word in a ufw rule line and where it
// starts. LIMIT is one of them: ufw's fourth action rate-limits rather than
// blocks, so treating it as no rule at all closes a port that is open.
func ufwAction(line string) (idx int, action string) {
	idx = -1
	for _, a := range []string{"ALLOW", "DENY", "REJECT", "LIMIT"} {
		if i := strings.Index(line, a); i >= 0 && (idx < 0 || i < idx) {
			idx, action = i, a
		}
	}
	return idx, action
}

// firewalldZone is one zone block of "firewall-cmd --list-all[-zones]".
type firewalldZone struct {
	name         string
	active       bool
	allows       bool
	targetAccept bool
}

// ParseFirewalld reads "firewall-cmd --state" and the zone listing.
//
// It reads every zone in the listing rather than the first, because the zone
// that matters is the one the target's interface is bound to, which is very
// often not the default zone: NetworkManager puts a wired interface in "home"
// on many desktop installs while the default stays "public".
func ParseFirewalld(state, zoneList string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "firewalld", Present: true}
	switch {
	case strings.Contains(state, "not running"):
		st.Active = No
	case strings.Contains(state, "running"):
		st.Active = Yes
	}
	if strings.Contains(zoneList, "FirewallD is not running") {
		st.Active = No
	}
	if st.Active == No {
		st.PortAllowed = Yes
		st.Summary = "firewalld is installed but not running."
		return st
	}

	zones := parseFirewalldZones(zoneList, port, proto)
	var active []firewalldZone
	for _, z := range zones {
		if z.active {
			active = append(active, z)
		}
	}
	if len(active) == 0 && len(zones) > 1 {
		// A full listing where nothing is bound to an interface says nothing
		// about which zone applies, and one of the built-in zones ("trusted")
		// accepts everything, so judging on all of them would report any port
		// as open.
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("no firewalld zone is bound to an interface, so which one governs %d/%s could not be established.", port, proto)
		st.Notes = append(st.Notes, "Check which zone this host's interface is in: sudo firewall-cmd --get-active-zones")
		return st
	}
	// With no active zone and a single-zone listing, that zone is the default
	// one, which is what firewalld applies to unassigned interfaces.
	considered := active
	if len(considered) == 0 {
		considered = zones
	}

	var allowing, names []string
	for _, z := range considered {
		names = append(names, z.name)
		if z.allows || z.targetAccept {
			allowing = append(allowing, z.name)
		}
		if z.targetAccept {
			st.DefaultInboundDeny = No
		}
	}
	if st.DefaultInboundDeny == Unknown {
		st.DefaultInboundDeny = Yes
	}

	switch {
	case len(allowing) > 0:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("firewalld zone %q allows %d/%s.", strings.Join(allowing, ", "), port, proto)
	case len(zones) > 1:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("no active firewalld zone (%s) has a rule for %d/%s, and their default is to drop.", strings.Join(names, ", "), port, proto)
	case len(zones) == 1:
		// Only one zone was readable, so a rule in the zone this interface is
		// really bound to would be invisible from here.
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("firewalld zone %q has no rule for %d/%s, and no other zone could be read.", names[0], port, proto)
		st.Notes = append(st.Notes, "List every zone to be sure the interface is not in another one: sudo firewall-cmd --list-all-zones")
	default:
		st.PortAllowed = Unknown
		st.Summary = "firewalld state could not be read (this usually needs root)."
	}
	return st
}

// parseFirewalldZones splits a zone listing into zones. Zone headers sit at
// column zero ("public (active)"); everything belonging to a zone is indented.
func parseFirewalldZones(text string, port int, proto string) []firewalldZone {
	var zones []firewalldZone
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") && !strings.Contains(line, ":") {
			zones = append(zones, firewalldZone{
				name:   strings.Fields(line)[0],
				active: strings.Contains(line, "(active)") || strings.Contains(line, "active)"),
			})
			continue
		}
		if len(zones) == 0 {
			continue
		}
		z := &zones[len(zones)-1]
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "ports":
			for _, spec := range strings.Fields(value) {
				if PortMatches(spec, port, proto) {
					z.allows = true
				}
			}
		case "services":
			for _, name := range strings.Fields(value) {
				if serviceCovers(name, port, proto) {
					z.allows = true
				}
			}
		case "target":
			if value == "ACCEPT" {
				z.targetAccept = true
			}
		}
	}
	return zones
}

// ParseNFTables reads "nft list ruleset" as a single verdict covering every
// family the ruleset filters.
//
// Where the ruleset keeps a table per family and the two disagree, the denying
// family wins: a port is only reachable over the family whose ruleset lets it
// in. SystemFirewall does not use this -- it calls ParseNFTablesByFamily, so
// that the IPv4 and IPv6 steps each get their own evidence -- and this form
// exists for a caller that wants one answer for the whole host.
func ParseNFTables(text string, port int, proto string) FirewallStatus {
	statuses := ParseNFTablesByFamily(text, port, proto)
	if len(statuses) == 1 {
		return statuses[0]
	}
	merged := statuses[0]
	merged.Family = FamilyBoth
	for _, st := range statuses[1:] {
		if st.Active == Yes {
			merged.Active = Yes
		}
		if st.DefaultInboundDeny == Yes {
			merged.DefaultInboundDeny = Yes
		}
		// No beats Unknown beats Yes: the strictest family decides.
		if st.PortAllowed == No || (st.PortAllowed == Unknown && merged.PortAllowed == Yes) {
			merged.PortAllowed = st.PortAllowed
			merged.Summary = st.Summary
			merged.Notes = st.Notes
		}
	}
	return merged
}

// ParseNFTablesByFamily reads "nft list ruleset" and returns one verdict per
// address family the ruleset filters.
//
// nftables keeps a table per family and prints them side by side: every host
// that uses iptables-nft -- which is the default on Debian and Ubuntu -- shows
// a "table ip filter" and a "table ip6 filter" in the same output, with
// different rules in each. Walking all of them into one verdict is how an
// IPv4 accept comes to stand in for an IPv6 drop, which is precisely the
// mistake the IPv6 firewall step exists to catch.
//
// A ruleset written entirely in the "inet" family covers both at once and
// still produces a single verdict, because there is only one answer to give.
func ParseNFTablesByFamily(text string, port int, proto string) []FirewallStatus {
	st := FirewallStatus{Tool: "nftables", Present: true}
	if strings.TrimSpace(text) == "" {
		st.Active = No
		st.PortAllowed = Yes
		st.Summary = "The nftables ruleset is empty, so it is not blocking anything."
		return []FirewallStatus{st}
	}
	if strings.Contains(text, "Operation not permitted") || strings.Contains(text, "permission denied") {
		st.PortAllowed = Unknown
		st.Summary = "The nftables ruleset could not be read; run reachdoc as root to inspect it."
		return []FirewallStatus{st}
	}

	chains, order := parseNFTChains(text)
	var base []*nftChain
	split := false
	for _, c := range order {
		if !c.hookInput {
			continue
		}
		family, ok := nftFamily(c.table)
		if !ok {
			// An arp or unrecognised table filters no TCP port, and reading it
			// as one would be inventing a verdict out of a chain that cannot
			// produce it.
			continue
		}
		base = append(base, c)
		if family != FamilyBoth {
			split = true
		}
	}
	if len(base) == 0 {
		st.PortAllowed = Unknown
		st.Summary = "The nftables ruleset has no input chain that applies."
		return []FirewallStatus{st}
	}
	if !split {
		return []FirewallStatus{nftFamilyVerdict(chains, base, FamilyBoth, port, proto)}
	}

	var out []FirewallStatus
	for _, family := range []AddrFamily{FamilyIPv4, FamilyIPv6} {
		var applies []*nftChain
		for _, c := range base {
			if f, _ := nftFamily(c.table); f.Covers(family) {
				applies = append(applies, c)
			}
		}
		if len(applies) == 0 {
			// Nothing in this ruleset filters that family at all, and an
			// absence of rules is not a verdict about them.
			continue
		}
		out = append(out, nftFamilyVerdict(chains, applies, family, port, proto))
	}
	return out
}

// nftFamily reads the address family out of an nftables table declaration.
// "nft list ruleset" always names it first: "table ip filter", "table ip6
// filter", "table inet filter".
func nftFamily(table string) (AddrFamily, bool) {
	fields := strings.Fields(table)
	if len(fields) == 0 {
		return FamilyBoth, false
	}
	switch fields[0] {
	case "ip":
		return FamilyIPv4, true
	case "ip6":
		return FamilyIPv6, true
	case "inet", "bridge", "netdev":
		return FamilyBoth, true
	default:
		return FamilyBoth, false
	}
}

// nftFamilyVerdict walks one family's base input chains and judges the port.
// Each family gets a walk of its own: sharing one would let a rule in the IPv4
// table answer a question about IPv6.
func nftFamilyVerdict(chains map[string]*nftChain, base []*nftChain, family AddrFamily, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "nftables", Present: true, Family: family, Active: Yes}

	w := &nftWalk{chains: chains, visited: map[string]bool{}, port: port, proto: proto}
	for _, c := range base {
		switch c.policyDeny {
		case Yes:
			st.DefaultInboundDeny = Yes
		case No:
			if st.DefaultInboundDeny == Unknown {
				st.DefaultInboundDeny = No
			}
		}
		w.walk(c, 0)
	}
	if w.baseDeny {
		// A base chain that ends in an unconditional drop or reject denies by
		// default whatever its declared policy says. firewalld's nftables
		// back end is written exactly like that.
		st.DefaultInboundDeny = Yes
	}

	switch {
	case w.dropped && !w.allowed:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("The nftables input chain explicitly drops %d/%s.", port, proto)
	case w.allowed:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("The nftables input chain accepts %d/%s.", port, proto)
	case w.unresolved:
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("The nftables input chain jumps to a chain that is not in this ruleset, so whether %d/%s is accepted could not be established.", port, proto)
	case st.DefaultInboundDeny == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("No nftables rule reachable from the input hook accepts %d/%s, and the chain's default is to deny.", port, proto)
	default:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("The nftables input chain accepts by default and nothing blocks %d/%s.", port, proto)
	}
	if family != FamilyBoth {
		st.Notes = append(st.Notes, fmt.Sprintf("This is the %s half of the ruleset. nftables keeps a table per family here, and the other family is judged on its own rules.", familyWord(family)))
	}
	return st
}

// familyWord names an address family the way the report spells it.
func familyWord(f AddrFamily) string {
	if f == FamilyIPv6 {
		return "IPv6"
	}
	return "IPv4"
}

// nftChain is one "chain NAME { ... }" block of an nft ruleset.
type nftChain struct {
	table      string
	name       string
	hookInput  bool
	policyDeny Tristate
	rules      []string
}

func nftKey(table, chain string) string { return table + "\x00" + chain }

// parseNFTChains indexes every chain in the ruleset, keyed by table and name,
// and returns them in the order they appear.
func parseNFTChains(text string) (map[string]*nftChain, []*nftChain) {
	chains := map[string]*nftChain{}
	var order []*nftChain
	var table string
	var cur *nftChain

	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "table ") && strings.HasSuffix(line, "{"):
			table = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "table "), "{"))
			cur = nil
			continue
		case strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{"):
			name := strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "chain "), "{")), `"`)
			cur = &nftChain{table: table, name: name}
			chains[nftKey(table, name)] = cur
			order = append(order, cur)
			continue
		case line == "}":
			cur = nil
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "type ") {
			// The base-chain declaration: "type filter hook input priority 0;
			// policy drop;".
			if strings.Contains(line, "hook input") {
				cur.hookInput = true
				switch {
				case strings.Contains(line, "policy drop"), strings.Contains(line, "policy reject"):
					cur.policyDeny = Yes
				case strings.Contains(line, "policy accept"):
					cur.policyDeny = No
				}
			}
			continue
		}
		cur.rules = append(cur.rules, line)
	}
	return chains, order
}

// nftWalk follows the input hook chains and the chains they jump to.
type nftWalk struct {
	chains  map[string]*nftChain
	visited map[string]bool
	port    int
	proto   string

	allowed    bool
	dropped    bool
	baseDeny   bool
	unresolved bool
}

func (w *nftWalk) walk(c *nftChain, depth int) {
	if c == nil {
		return
	}
	if depth > maxChainDepth {
		w.unresolved = true
		return
	}
	key := nftKey(c.table, c.name)
	if w.visited[key] {
		return
	}
	w.visited[key] = true

	for _, rule := range c.rules {
		tokens := strings.Fields(rule)
		verdict := nftVerdict(tokens)
		match, aboutPorts := nftRulePort(tokens, w.port, w.proto)

		if aboutPorts && match {
			switch verdict {
			case "accept":
				w.allowed = true
			case "drop", "reject":
				w.dropped = true
			}
		}
		if depth == 0 && !aboutPorts && nftUnconditionalDeny(tokens) {
			w.baseDeny = true
		}
		target, isJump := nftJumpTarget(tokens)
		if !isJump {
			continue
		}
		if aboutPorts && !match {
			continue // the jump is guarded by a different port
		}
		next := w.chains[nftKey(c.table, target)]
		if next == nil {
			w.unresolved = true
			continue
		}
		w.walk(next, depth+1)
	}
}

// nftVerdict returns the terminal statement of a rule: accept, drop or reject.
func nftVerdict(tokens []string) string {
	for _, t := range tokens {
		switch t {
		case "accept", "drop", "reject":
			return t
		}
	}
	return ""
}

// nftJumpTarget returns the chain a rule jumps or goes to.
func nftJumpTarget(tokens []string) (string, bool) {
	for i, t := range tokens {
		if (t == "jump" || t == "goto") && i+1 < len(tokens) {
			return strings.Trim(tokens[i+1], `"`), true
		}
	}
	return "", false
}

// nftUnconditionalDeny reports whether a rule drops or rejects everything that
// reaches it, i.e. whether it is a chain's catch-all.
func nftUnconditionalDeny(tokens []string) bool {
	i := 0
	if i < len(tokens) && tokens[i] == "counter" {
		i++
		for i+1 < len(tokens) && (tokens[i] == "packets" || tokens[i] == "bytes") {
			i += 2
		}
	}
	return i < len(tokens) && (tokens[i] == "drop" || tokens[i] == "reject")
}

// nftRulePort reads a rule's destination-port expression.
//
// It reads the operand positionally, because "nft list ruleset" prints packet
// and byte counters as bare numbers: matching every number on the line against
// the target port makes "tcp dport 22 counter packets 12 bytes 8096 accept"
// look like a rule about port 8096.
func nftRulePort(tokens []string, port int, proto string) (match, aboutPorts bool) {
	for i := 1; i < len(tokens); i++ {
		if tokens[i] != "dport" {
			continue
		}
		if !strings.EqualFold(tokens[i-1], proto) && tokens[i-1] != "th" {
			continue
		}
		elems, negated, ok := nftPortOperand(tokens, i+1)
		if !ok {
			continue
		}
		aboutPorts = true
		hit := false
		for _, e := range elems {
			if PortMatches(e, port, proto) {
				hit = true
			}
		}
		if negated {
			hit = !hit
		}
		if hit {
			return true, true
		}
	}
	return false, aboutPorts
}

// nftPortOperand reads the port operand that starts at tokens[i]: a number, a
// range, or a "{ a, b }" set, optionally negated with "!=".
func nftPortOperand(tokens []string, i int) (elems []string, negated, ok bool) {
	if i < len(tokens) && (tokens[i] == "!=" || tokens[i] == "!") {
		negated = true
		i++
	}
	if i >= len(tokens) {
		return nil, negated, false
	}
	if strings.HasPrefix(tokens[i], "{") {
		for ; i < len(tokens); i++ {
			for _, part := range strings.Split(strings.Trim(tokens[i], "{}"), ",") {
				if part = strings.TrimSpace(part); isPortLike(part) {
					elems = append(elems, part)
				}
			}
			if strings.Contains(tokens[i], "}") {
				break
			}
		}
		return elems, negated, len(elems) > 0
	}
	if !isPortLike(tokens[i]) {
		return nil, negated, false
	}
	return []string{tokens[i]}, negated, true
}

// isPortLike reports whether a token is a port number or a port range.
func isPortLike(s string) bool {
	if s == "" {
		return false
	}
	lo, hi, isRange := strings.Cut(s, "-")
	if !isRange {
		return allDigits(s)
	}
	return allDigits(lo) && allDigits(hi)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// maxChainDepth bounds how far a firewall walk follows jumps between chains.
// Real rulesets nest three or four deep; anything past this is a loop.
const maxChainDepth = 16

// iptablesVerdict are the built-in targets that decide a packet's fate.
var iptablesVerdict = map[string]bool{
	"ACCEPT": true, "DROP": true, "REJECT": true, "RETURN": true, "QUEUE": true,
}

// iptablesAnnotating are target extensions that mark or log a packet and let it
// carry on down the same chain. They decide nothing, so the walk steps over
// them instead of recording an unreadable jump.
var iptablesAnnotating = map[string]bool{
	"LOG": true, "NFLOG": true, "ULOG": true, "TRACE": true, "AUDIT": true,
	"MARK": true, "CONNMARK": true, "SECMARK": true, "CONNSECMARK": true,
	"TOS": true, "DSCP": true, "TTL": true, "HL": true, "TCPMSS": true,
	"CLASSIFY": true, "NOTRACK": true, "CT": true, "SET": true, "TEE": true,
	"RATEEST": true, "IDLETIMER": true, "HMARK": true, "SYNPROXY": true,
}

// ParseIPTables reads "iptables -S".
//
// It follows jumps. Every mainstream front end -- ufw, firewalld, Docker,
// fail2ban -- leaves the INPUT policy at DROP and puts its accept rules in its
// own chains, so a parser that reads only "-A INPUT" reports a port that ufw
// explicitly opened as blocked.
func ParseIPTables(text string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "iptables", Present: true}
	if strings.Contains(text, "Permission denied") || strings.Contains(text, "must be root") {
		st.PortAllowed = Unknown
		st.Summary = "The iptables ruleset could not be read; run reachdoc as root to inspect it."
		return st
	}

	w := &iptablesWalk{
		rules:   map[string][]string{},
		chains:  map[string]bool{},
		visited: map[string]bool{},
		port:    port,
		proto:   proto,
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "-P", "--policy":
			st.Active = Yes
			w.chains[fields[1]] = true
			if fields[1] == "INPUT" && len(fields) >= 3 {
				if fields[2] == "DROP" || fields[2] == "REJECT" {
					st.DefaultInboundDeny = Yes
				} else {
					st.DefaultInboundDeny = No
				}
			}
		case "-N", "--new-chain":
			st.Active = Yes
			w.chains[fields[1]] = true
		case "-A", "--append":
			st.Active = Yes
			w.chains[fields[1]] = true
			w.rules[fields[1]] = append(w.rules[fields[1]], line)
		}
	}
	w.walk("INPUT", 0)

	switch {
	case w.dropped && !w.allowed:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("An iptables rule reachable from INPUT drops %d/%s.", port, proto)
	case w.allowed:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("An iptables rule reachable from INPUT accepts %d/%s.", port, proto)
	case w.unresolved:
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("The iptables INPUT chain jumps to a target reachdoc could not follow, so whether %d/%s is accepted is not decidable from this ruleset.", port, proto)
	case st.DefaultInboundDeny == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("The iptables INPUT policy is DROP and no rule in any chain it reaches accepts %d/%s.", port, proto)
	case st.DefaultInboundDeny == No:
		st.PortAllowed = Yes
		st.Summary = "The iptables INPUT policy is ACCEPT and nothing blocks this port."
	default:
		st.PortAllowed = Unknown
		st.Summary = "The iptables ruleset could not be interpreted."
	}
	return st
}

// iptablesWalk follows INPUT and every user chain it jumps to.
type iptablesWalk struct {
	rules   map[string][]string // chain name -> its "-A" lines, in order
	chains  map[string]bool     // every chain the dump declares
	visited map[string]bool
	port    int
	proto   string

	allowed    bool
	dropped    bool
	unresolved bool
}

func (w *iptablesWalk) walk(chain string, depth int) {
	if depth > maxChainDepth {
		w.unresolved = true
		return
	}
	if w.visited[chain] {
		return
	}
	w.visited[chain] = true

	for _, line := range w.rules[chain] {
		target := iptablesTarget(line)
		if target == "" {
			continue
		}
		scope := iptablesPortScope(line, w.port, w.proto)
		switch {
		case iptablesVerdict[target]:
			if scope != scopeCovers {
				continue
			}
			switch target {
			case "ACCEPT":
				w.allowed = true
			case "DROP", "REJECT":
				w.dropped = true
			}
		case iptablesAnnotating[target]:
			// Marks or logs the packet; the chain carries on.
		case w.chains[target]:
			if scope == scopeExcludes {
				continue // this jump cannot apply to the port being diagnosed
			}
			w.walk(target, depth+1)
		default:
			// A target extension reachdoc does not know. Saying "blocked" from
			// a ruleset that was only partly understood is worse than saying so.
			w.unresolved = true
		}
	}
}

// iptablesTarget returns the -j/-g target of a rule, or "".
func iptablesTarget(line string) string {
	fields := strings.Fields(line)
	for i, f := range fields {
		switch f {
		case "-j", "--jump", "-g", "--goto":
			if i+1 < len(fields) {
				return fields[i+1]
			}
		}
	}
	return ""
}

// portScope says how a rule relates to the port being diagnosed.
type portScope int

const (
	// scopeUnclear means the rule matches some traffic that may or may not
	// include this port: an interface or connection-state rule, typically.
	scopeUnclear portScope = iota
	// scopeCovers means the rule certainly applies to this port.
	scopeCovers
	// scopeExcludes means the rule cannot apply to this port at all.
	scopeExcludes
)

// iptablesPortScope decides whether one rule concerns port/proto.
func iptablesPortScope(line string, port int, proto string) portScope {
	fields := strings.Fields(line)
	var (
		namedProto string
		inIface    string
		dports     []string
		negated    bool
		sawDport   bool
	)
	for i, f := range fields {
		switch f {
		case "-p", "--protocol":
			if i+1 < len(fields) {
				namedProto = fields[i+1]
			}
		case "-i", "--in-interface":
			if i+1 < len(fields) {
				inIface = fields[i+1]
			}
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			if i+1 < len(fields) {
				sawDport = true
				if i > 0 && fields[i-1] == "!" {
					negated = true
				}
				dports = append(dports, strings.Split(fields[i+1], ",")...)
			}
		}
	}
	if inIface == "lo" {
		// Loopback-only rules say nothing about traffic from elsewhere.
		return scopeExcludes
	}
	if namedProto != "" && !strings.EqualFold(namedProto, proto) {
		return scopeExcludes
	}
	if sawDport {
		match := false
		for _, p := range dports {
			if PortMatches(p, port, proto) {
				match = true
			}
		}
		if negated {
			match = !match
		}
		if match {
			return scopeCovers
		}
		return scopeExcludes
	}
	if strings.EqualFold(namedProto, proto) {
		// "-p tcp -j ACCEPT" with no port match covers every TCP port.
		return scopeCovers
	}
	return scopeUnclear
}

// ParsePF reads "pfctl -s info" and "pfctl -s rules".
func ParsePF(info, rules string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "pf", Present: true}
	switch {
	case strings.Contains(info, "Status: Enabled"):
		st.Active = Yes
	case strings.Contains(info, "Status: Disabled"):
		st.Active = No
	}
	if strings.Contains(info, "Operation not permitted") || strings.Contains(info, "permission denied") {
		st.PortAllowed = Unknown
		st.Summary = "pf state could not be read; run reachdoc with sudo to inspect it."
		return st
	}

	var blocked, passed bool
	sc := bufio.NewScanner(strings.NewReader(rules))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		isBlock := strings.HasPrefix(line, "block")
		isPass := strings.HasPrefix(line, "pass")
		if !isBlock && !isPass {
			continue
		}
		if strings.Contains(line, " out ") {
			continue
		}
		if strings.Contains(line, "proto "+proto) || !strings.Contains(line, "proto ") {
			if match, aboutPorts := pfPortMatches(strings.Fields(line), port); aboutPorts {
				if match {
					if isBlock {
						blocked = true
					} else {
						passed = true
					}
				}
				continue
			}
			// A catch-all "block in all" matters even without a port.
			if isBlock && strings.HasSuffix(line, "all") {
				st.DefaultInboundDeny = Yes
			}
		}
	}

	switch {
	case st.Active == No:
		st.PortAllowed = Yes
		st.Summary = "pf is present but disabled, so it is not blocking anything."
	case blocked && !passed:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("A pf rule blocks inbound %d/%s.", port, proto)
	case passed:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("A pf rule passes inbound %d/%s.", port, proto)
	case st.DefaultInboundDeny == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("pf blocks inbound traffic by default and no rule passes %d/%s.", port, proto)
	case st.Active == Yes:
		st.PortAllowed = Unknown
		st.Summary = "pf is enabled; its ruleset does not obviously mention this port."
		st.Notes = append(st.Notes, "On macOS pf is enabled by default with a permissive ruleset, so this is usually not the problem.")
	default:
		st.PortAllowed = Unknown
		st.Summary = "pf state could not be determined."
	}
	return st
}

// pfPortMatches reads the destination-port operand of a pf rule.
//
// pfctl writes it as "port = N", "port N", "port != N", "port < N", "port N:M"
// or "port N >< M". A substring test for "port N" matches every rule whose port
// merely begins with those digits, which is how a rule about 8096 ends up being
// reported as a rule about port 80.
//
// Only the destination port counts: pfctl prints "from ADDR port A to ADDR
// port B", so anything before the last "to" is a source port.
func pfPortMatches(fields []string, port int) (match, aboutPorts bool) {
	start := 0
	for i, f := range fields {
		if f == "to" {
			start = i + 1
		}
	}
	for i := start; i < len(fields); i++ {
		if fields[i] != "port" {
			continue
		}
		rest := fields[i+1:]
		op := "="
		if len(rest) > 0 {
			switch rest[0] {
			case "=", "!=", "<", ">", "<=", ">=":
				op, rest = rest[0], rest[1:]
			}
		}
		if len(rest) == 0 {
			continue
		}
		lo, hi, isRange := pfPortRange(rest[0])
		if !isRange {
			var ok bool
			if lo, ok = pfPortNumber(rest[0]); !ok {
				// "port { 22, 80 }" and other forms pfctl expands before it
				// prints them; nothing to decide from here.
				continue
			}
			hi = lo
		}
		aboutPorts = true
		if isRange {
			if port >= lo && port <= hi {
				match = true
			}
			continue
		}
		// Two-operand range forms: "port 2000 >< 3000" (between, exclusive)
		// and "port 2000 <> 3000" (outside, exclusive).
		if len(rest) >= 3 && (rest[1] == "><" || rest[1] == "<>") {
			high, ok := pfPortNumber(rest[2])
			if !ok {
				continue
			}
			inside := port > lo && port < high
			if (rest[1] == "><" && inside) || (rest[1] == "<>" && !inside) {
				match = true
			}
			continue
		}
		switch op {
		case "=":
			match = match || port == lo
		case "!=":
			match = match || port != lo
		case "<":
			match = match || port < lo
		case "<=":
			match = match || port <= lo
		case ">":
			match = match || port > lo
		case ">=":
			match = match || port >= lo
		}
	}
	return match, aboutPorts
}

func pfPortNumber(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

func pfPortRange(s string) (lo, hi int, ok bool) {
	l, h, isRange := strings.Cut(s, ":")
	if !isRange {
		return 0, 0, false
	}
	lo, okLo := pfPortNumber(l)
	hi, okHi := pfPortNumber(h)
	return lo, hi, okLo && okHi
}

// ParseMacAppFirewall reads
// "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate".
func ParseMacAppFirewall(text string) FirewallStatus {
	st := FirewallStatus{Tool: "macos-application-firewall", Present: true}
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "state = 1"), strings.Contains(lower, "state = 2"), strings.Contains(lower, "firewall is enabled"):
		st.Active = Yes
		st.PortAllowed = Unknown
		st.DefaultInboundDeny = Yes
		st.Summary = "The macOS application firewall is on. It filters by application, not by port."
		st.Notes = append(st.Notes,
			"macOS asks per application whether to accept incoming connections; a binary that was never approved is silently blocked.",
			"Check System Settings > Network > Firewall > Options for your service's binary.")
	case strings.Contains(lower, "state = 0"), strings.Contains(lower, "firewall is disabled"):
		st.Active = No
		st.PortAllowed = Yes
		st.Summary = "The macOS application firewall is off."
	default:
		st.PortAllowed = Unknown
		st.Summary = "The macOS application firewall state could not be read."
	}
	return st
}

// ParseWindowsFirewall reads "netsh advfirewall show allprofiles".
func ParseWindowsFirewall(text string) FirewallStatus {
	st := FirewallStatus{Tool: "windows-firewall", Present: true}
	var profile string
	var onProfiles, offProfiles []string
	blockInbound := false

	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasSuffix(line, "Profile Settings:") {
			profile = strings.TrimSpace(strings.TrimSuffix(line, "Profile Settings:"))
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "state":
			if strings.EqualFold(fields[1], "ON") {
				onProfiles = append(onProfiles, profile)
			} else {
				offProfiles = append(offProfiles, profile)
			}
		case "firewall":
			if strings.Contains(strings.ToLower(line), "blockinbound") {
				blockInbound = true
			}
		}
	}

	switch {
	case len(onProfiles) > 0:
		st.Active = Yes
		st.PortAllowed = Unknown
		if blockInbound {
			st.DefaultInboundDeny = Yes
		}
		st.Summary = fmt.Sprintf("Windows Firewall is on for the %s profile(s).", strings.Join(onProfiles, ", "))
		st.Notes = append(st.Notes, "Windows blocks inbound connections unless a rule allows them; the rule must apply to the profile the network is classified as.")
	case len(offProfiles) > 0:
		st.Active = No
		st.PortAllowed = Yes
		st.Summary = "Windows Firewall is off for every profile."
	default:
		st.PortAllowed = Unknown
		st.Summary = "Windows Firewall state could not be read."
	}
	return st
}
