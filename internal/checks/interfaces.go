package checks

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// HostInterfaces enumerates the host's interfaces and classifies its addresses,
// which is what every later step needs to know: which address is the LAN one,
// whether there is a globally routable IPv6 address, and whether the host has
// any usable address at all.
func HostInterfaces() Check {
	return New("host_interfaces", "Host interfaces", runHostInterfaces)
}

func runHostInterfaces(_ context.Context, env *Env) Result {
	if env.Interfaces == nil {
		return warn("Network interfaces could not be enumerated.")
	}
	ifaces, err := env.Interfaces.Interfaces()
	if err != nil {
		return warn("Network interfaces could not be enumerated.").
			withDetail("Later steps will fall back to what they can reach rather than what this host claims to have.").
			withErr(err)
	}

	var (
		detail    []string
		lan       []netip.Addr
		globalV6  []netip.Addr
		linkLocal []netip.Addr
		publicV4  []netip.Addr
		anyUp     bool
	)

	for _, ifc := range ifaces {
		if ifc.Loopback {
			continue
		}
		if !ifc.Up {
			if len(ifc.Addrs) > 0 {
				detail = append(detail, fmt.Sprintf("%s is down (%d address(es) configured)", ifc.Name, len(ifc.Addrs)))
			}
			continue
		}
		for _, p := range ifc.Addrs {
			a := p.Addr().Unmap()
			class := netprobe.Classify(a)
			detail = append(detail, fmt.Sprintf("%-10s %-40s %s", ifc.Name, p.String(), class.Describe()))
			switch class {
			case netprobe.ClassPrivate, netprobe.ClassCGNAT:
				anyUp = true
				lan = append(lan, a)
				if a.Is6() {
					// A unique-local IPv6 address is a LAN address, not a
					// globally routable one.
					continue
				}
			case netprobe.ClassPublic:
				anyUp = true
				lan = append(lan, a)
				if a.Is6() {
					globalV6 = append(globalV6, a)
				} else {
					publicV4 = append(publicV4, a)
				}
			case netprobe.ClassLinkLocal:
				linkLocal = append(linkLocal, a)
			}
		}
	}

	sort.Slice(lan, func(i, j int) bool {
		// IPv4 first: it is the address a self-hoster recognises.
		if lan[i].Is4() != lan[j].Is4() {
			return lan[i].Is4()
		}
		return lan[i].Less(lan[j])
	})
	env.State.LANAddrs = lan
	env.State.GlobalV6 = globalV6

	res := Result{Facts: map[string]any{
		"addresses":            addrStrings(lan),
		"global_ipv6":          addrStrings(globalV6),
		"link_local_addresses": addrStrings(linkLocal),
		"interface_count":      len(ifaces),
	}}
	res.Detail = detail

	switch {
	case !anyUp && len(linkLocal) > 0:
		res.Status = StatusFail
		res.Summary = "This host has only link-local addresses, so it is not on a working network."
		res.Fix = []string{
			"A link-local address (169.254.x.x or fe80::) means no DHCP server answered. Check the cable or Wi-Fi association, then renew the lease.",
		}
	case !anyUp:
		res.Status = StatusFail
		res.Summary = "This host has no usable non-loopback address."
		res.Fix = []string{
			"Bring up a network interface and obtain an address before diagnosing anything further; nothing can reach a host that is not on a network.",
		}
	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("This host has %s.", describeAddrSet(lan, globalV6))
		if len(publicV4) > 0 {
			res.Detail = append(res.Detail,
				"This host holds a public IPv4 address directly, so there is no home router doing NAT in front of it. Port forwarding does not apply; the only thing between the internet and the service is the local firewall.")
		}
	}
	return res
}

func describeAddrSet(lan, globalV6 []netip.Addr) string {
	var parts []string
	var v4 []netip.Addr
	for _, a := range lan {
		if a.Is4() {
			v4 = append(v4, a)
		}
	}
	if len(v4) > 0 {
		parts = append(parts, "IPv4 address "+joinAddrs(v4))
	}
	if len(globalV6) > 0 {
		parts = append(parts, "globally routable IPv6 address "+joinAddrs(globalV6))
	}
	if len(parts) == 0 {
		return "at least one non-loopback address"
	}
	return strings.Join(parts, " and ")
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}
