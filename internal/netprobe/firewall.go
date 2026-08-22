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
		if text, ok := run("firewall-cmd", "--list-all"); ok {
			state, _ := run("firewall-cmd", "--state")
			out = append(out, ParseFirewalld(state, text, port, proto))
		}
		if text, ok := run("nft", "list", "ruleset"); ok {
			out = append(out, ParseNFTables(text, port, proto))
		}
		if text, ok := run("iptables", "-S"); ok {
			out = append(out, ParseIPTables(text, port, proto))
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
	var denied bool

	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		lower := strings.ToLower(line)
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
		if !strings.Contains(line, "ALLOW") && !strings.Contains(line, "DENY") && !strings.Contains(line, "REJECT") {
			continue
		}
		// Rule lines look like:
		//   8096/tcp                   ALLOW IN    Anywhere
		//   8096                       ALLOW IN    192.168.0.0/16
		//   22/tcp (v6)                ALLOW IN    Anywhere (v6)
		idx := strings.Index(line, "ALLOW")
		action := "ALLOW"
		if idx < 0 {
			if i := strings.Index(line, "DENY"); i >= 0 {
				idx, action = i, "DENY"
			} else {
				idx, action = strings.Index(line, "REJECT"), "REJECT"
			}
		}
		if idx <= 0 {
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
		if action != "ALLOW" {
			denied = true
			continue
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
	case allowedRestricted:
		st.PortAllowed = Unknown
		st.Summary = fmt.Sprintf("ufw allows %d/%s only from %s.", port, proto, strings.Join(restrictions, ", "))
		st.Notes = append(st.Notes, "Clients outside those source ranges are still blocked, which includes everyone on the public internet.")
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

// ParseFirewalld reads "firewall-cmd --state" and "firewall-cmd --list-all".
func ParseFirewalld(state, listAll string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "firewalld", Present: true}
	switch {
	case strings.Contains(state, "not running"):
		st.Active = No
	case strings.Contains(state, "running"):
		st.Active = Yes
	}
	if strings.Contains(listAll, "FirewallD is not running") {
		st.Active = No
	}

	var zone string
	var allowed bool
	sc := bufio.NewScanner(strings.NewReader(listAll))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if zone == "" && strings.HasSuffix(line, "(active)") {
			zone = strings.TrimSpace(strings.TrimSuffix(line, "(active)"))
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "ports":
			for _, spec := range strings.Fields(value) {
				if PortMatches(spec, port, proto) {
					allowed = true
				}
			}
		case "services":
			for _, name := range strings.Fields(value) {
				if serviceCovers(name, port, proto) {
					allowed = true
				}
			}
		case "target":
			if value == "ACCEPT" {
				allowed = true
				st.DefaultInboundDeny = No
			}
		}
	}
	if st.DefaultInboundDeny == Unknown && st.Active == Yes {
		st.DefaultInboundDeny = Yes
	}

	switch {
	case st.Active == No:
		st.PortAllowed = Yes
		st.Summary = "firewalld is installed but not running."
	case allowed:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("firewalld zone %q allows %d/%s.", zone, port, proto)
	case st.Active == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("firewalld zone %q has no rule for %d/%s, and its default is to drop.", zone, port, proto)
	default:
		st.PortAllowed = Unknown
		st.Summary = "firewalld state could not be read (this usually needs root)."
	}
	return st
}

// ParseNFTables reads "nft list ruleset".
func ParseNFTables(text string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "nftables", Present: true}
	if strings.TrimSpace(text) == "" {
		st.Active = No
		st.PortAllowed = Yes
		st.Summary = "The nftables ruleset is empty, so it is not blocking anything."
		return st
	}
	if strings.Contains(text, "Operation not permitted") || strings.Contains(text, "permission denied") {
		st.PortAllowed = Unknown
		st.Summary = "The nftables ruleset could not be read; run reachdoc as root to inspect it."
		return st
	}

	var inInputChain bool
	var allowed, dropped bool
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.Contains(line, "hook input") {
			inInputChain = true
			st.Active = Yes
			switch {
			case strings.Contains(line, "policy drop"), strings.Contains(line, "policy reject"):
				st.DefaultInboundDeny = Yes
			case strings.Contains(line, "policy accept"):
				st.DefaultInboundDeny = No
			}
			continue
		}
		if line == "}" {
			inInputChain = false
			continue
		}
		if !inInputChain || !strings.HasPrefix(line, proto+" dport") {
			continue
		}
		spec := strings.TrimSpace(strings.TrimPrefix(line, proto+" dport"))
		verdictAccept := strings.Contains(spec, "accept")
		verdictDrop := strings.Contains(spec, "drop") || strings.Contains(spec, "reject")
		spec = strings.NewReplacer("accept", "", "drop", "", "reject", "", "counter", "", "{", " ", "}", " ", ",", " ").Replace(spec)
		for _, field := range strings.Fields(spec) {
			if !PortMatches(field, port, proto) {
				continue
			}
			if verdictAccept {
				allowed = true
			}
			if verdictDrop {
				dropped = true
			}
		}
	}

	switch {
	case dropped && !allowed:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("The nftables input chain explicitly drops %d/%s.", port, proto)
	case allowed:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("The nftables input chain accepts %d/%s.", port, proto)
	case st.DefaultInboundDeny == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("The nftables input chain has policy drop and no rule for %d/%s.", port, proto)
	case st.Active == Yes:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("The nftables input chain has policy accept and no rule blocking %d/%s.", port, proto)
	default:
		st.PortAllowed = Unknown
		st.Summary = "The nftables ruleset has no input chain that applies."
	}
	return st
}

// ParseIPTables reads "iptables -S".
func ParseIPTables(text string, port int, proto string) FirewallStatus {
	st := FirewallStatus{Tool: "iptables", Present: true}
	if strings.Contains(text, "Permission denied") || strings.Contains(text, "must be root") {
		st.PortAllowed = Unknown
		st.Summary = "The iptables ruleset could not be read; run reachdoc as root to inspect it."
		return st
	}
	var allowed, dropped bool
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "-P INPUT"):
			st.Active = Yes
			if strings.Contains(line, "DROP") || strings.Contains(line, "REJECT") {
				st.DefaultInboundDeny = Yes
			} else {
				st.DefaultInboundDeny = No
			}
			continue
		case !strings.HasPrefix(line, "-A INPUT"):
			continue
		}
		st.Active = Yes
		if !strings.Contains(line, "-p "+proto) {
			continue
		}
		fields := strings.Fields(line)
		var ports []string
		for i, f := range fields {
			if (f == "--dport" || f == "--dports" || f == "--destination-port") && i+1 < len(fields) {
				ports = append(ports, strings.Split(fields[i+1], ",")...)
			}
		}
		var match bool
		for _, p := range ports {
			if PortMatches(p, port, proto) {
				match = true
			}
		}
		if !match {
			continue
		}
		switch {
		case strings.Contains(line, "-j ACCEPT"):
			allowed = true
		case strings.Contains(line, "-j DROP"), strings.Contains(line, "-j REJECT"):
			dropped = true
		}
	}

	switch {
	case dropped && !allowed:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("An iptables INPUT rule drops %d/%s.", port, proto)
	case allowed:
		st.PortAllowed = Yes
		st.Summary = fmt.Sprintf("An iptables INPUT rule accepts %d/%s.", port, proto)
	case st.DefaultInboundDeny == Yes:
		st.PortAllowed = No
		st.Summary = fmt.Sprintf("The iptables INPUT policy is DROP and no rule accepts %d/%s.", port, proto)
	case st.DefaultInboundDeny == No:
		st.PortAllowed = Yes
		st.Summary = "The iptables INPUT policy is ACCEPT and nothing blocks this port."
	default:
		st.PortAllowed = Unknown
		st.Summary = "The iptables ruleset could not be interpreted."
	}
	return st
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
			if strings.Contains(line, "port = "+strconv.Itoa(port)) || strings.Contains(line, "port "+strconv.Itoa(port)) {
				if isBlock {
					blocked = true
				} else {
					passed = true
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
