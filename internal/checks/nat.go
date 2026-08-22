package checks

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// NATSituation names what stands between this host and the public internet.
// The values are stable strings; they appear verbatim in --json output.
type NATSituation string

const (
	// NATUnknown means there was not enough evidence to decide.
	NATUnknown NATSituation = "unknown"
	// NATDirect means this host holds the public address itself: no NAT.
	NATDirect NATSituation = "direct"
	// NATSingle means one translation, the ordinary home-router case, where a
	// port forward is what makes inbound connections work.
	NATSingle NATSituation = "single-nat"
	// NATDouble means two translations, so a port forward on the near router
	// is not enough.
	NATDouble NATSituation = "double-nat"
	// NATCarrier means the ISP is translating, and no port forward the
	// customer can configure will ever make inbound IPv4 work.
	NATCarrier NATSituation = "cgnat"
)

// InboundPossible reports whether an inbound IPv4 connection can be made to
// work by anything the user controls.
func (s NATSituation) InboundPossible() bool {
	return s == NATDirect || s == NATSingle || s == NATDouble
}

// NATView is everything the classifier looks at, for one address family.
type NATView struct {
	// Egress is the source address this host uses towards the internet.
	Egress netip.Addr
	// WAN is the router's own outside address, which only the user can read
	// off the router's status page, so it arrives via --wan-ip.
	WAN netip.Addr
	// Public is the address the internet actually sees.
	Public netip.Addr
}

// ClassifyNAT decides how many translations sit between this host and the
// internet, and returns the observation that decided it.
//
// The order of the tests matters. Carrier-grade NAT is checked first and from
// every angle, because it is the one situation where the usual advice -- add a
// port forward -- is not merely unhelpful but impossible, and because it hides
// behind a perfectly ordinary-looking LAN.
func ClassifyNAT(v NATView) (NATSituation, string) {
	egress, wan, public := unmap(v.Egress), unmap(v.WAN), unmap(v.Public)

	switch {
	case wan.IsValid() && netprobe.IsCGNAT(wan):
		return NATCarrier, fmt.Sprintf("The router's WAN address %s is inside 100.64.0.0/10, the range reserved for carrier-grade NAT (RFC 6598).", wan)
	case egress.IsValid() && netprobe.IsCGNAT(egress):
		return NATCarrier, fmt.Sprintf("This host's own address %s is inside 100.64.0.0/10, the range reserved for carrier-grade NAT (RFC 6598).", egress)
	case public.IsValid() && netprobe.IsCGNAT(public):
		return NATCarrier, fmt.Sprintf("The address the internet reports for this connection, %s, is itself inside 100.64.0.0/10 (RFC 6598).", public)
	}

	if !public.IsValid() {
		return NATUnknown, "The address the internet sees for this host is not known, so the number of translations cannot be counted."
	}

	if egress.IsValid() && egress == public {
		return NATDirect, fmt.Sprintf("This host's own address %s is the address the internet sees, so nothing is translating.", public)
	}

	if wan.IsValid() {
		switch {
		case netprobe.IsPrivateLAN(wan):
			return NATDouble, fmt.Sprintf("The router's WAN address %s is itself a private address, so a second router is translating between it and the internet.", wan)
		case wan == public:
			return NATSingle, fmt.Sprintf("The router's WAN address %s is exactly the address the internet sees, so there is one translation.", wan)
		case netprobe.IsPublic(wan):
			return NATDouble, fmt.Sprintf("The router's WAN address %s is public but is not the address the internet sees (%s), so something upstream is translating as well.", wan, public)
		default:
			return NATUnknown, fmt.Sprintf("The router's WAN address %s is %s, which does not fit any ordinary arrangement.", wan, netprobe.Classify(wan).Describe())
		}
	}

	if !egress.IsValid() {
		return NATUnknown, "This host's source address towards the internet could not be determined."
	}

	switch {
	case netprobe.IsPrivateLAN(egress) && netprobe.IsPublic(public):
		return NATSingle, fmt.Sprintf("This host has the private address %s while the internet sees %s, so at least one router is translating.", egress, public)
	case netprobe.IsPublic(egress) && netprobe.IsPublic(public):
		return NATSingle, fmt.Sprintf("This host holds the public address %s, but the internet sees %s, so something upstream is translating.", egress, public)
	default:
		return NATUnknown, fmt.Sprintf("This host's address %s is %s, which does not fit any ordinary arrangement.", egress, netprobe.Classify(egress).Describe())
	}
}

func unmap(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return a
	}
	return a.Unmap().WithZone("")
}

// NATAndCGNAT compares this host's own address with the address the internet
// sees for it, and names what sits in between.
func NATAndCGNAT() Check {
	return New("nat", "NAT and CGNAT", runNAT)
}

func runNAT(ctx context.Context, env *Env) Result {
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is somewhere else, so this machine's own path to the internet says nothing about it.", env.Target.Host))
	}

	env.State.EgressV4 = egressAddr(ctx, env, "udp4")
	env.State.EgressV6 = egressAddr(ctx, env, "udp6")
	pub4, pub6, perr4, perr6 := env.PublicAddrs(ctx)

	view4 := NATView{Egress: env.State.EgressV4, Public: pub4.Addr}
	view6 := NATView{Egress: env.State.EgressV6, Public: pub6.Addr}
	if hint := unmap(env.WANHint); hint.IsValid() {
		if hint.Is4() {
			view4.WAN = hint
		} else {
			view6.WAN = hint
		}
	}

	sit4, why4 := ClassifyNAT(view4)
	sit6, why6 := ClassifyNAT(view6)
	env.State.NATv4, env.State.NATv6 = sit4, sit6

	res := Result{Facts: map[string]any{
		"ipv4": natFacts(view4, sit4),
		"ipv6": natFacts(view6, sit6),
	}}
	res = res.withDetail(
		addrLine("This host's IPv4 source address towards the internet", view4.Egress),
		addrLine("The IPv4 address the internet sees", view4.Public)+sourceSuffix(pub4),
		addrLine("The router's WAN address, as given by --wan-ip", view4.WAN),
		why4,
	)
	if view6.Egress.IsValid() || view6.Public.IsValid() {
		res = res.withDetail(
			addrLine("This host's IPv6 source address", view6.Egress),
			addrLine("The IPv6 address the internet sees", view6.Public)+sourceSuffix(pub6),
			why6,
		)
	}

	ipv6Works := sit6 == NATDirect

	switch sit4 {
	case NATCarrier:
		return carrierResult(res, view6.Public, ipv6Works, env)
	case NATDouble:
		res.Status = StatusFail
		res.Summary = "There are two layers of NAT between this host and the internet, so a port forward on your own router is not enough."
		res.Detail = append(res.Detail,
			"Inbound packets have to be translated twice: once by the device that holds the public address, and again by the router this host sits behind. A forward configured on only one of them delivers the packets to the other one, which drops them.")
		res.Fix = []string{
			fmt.Sprintf("Configure a port forward on the upstream device as well, aimed at the WAN address of the near router (%s), and keep the same external port on both.", view4.WAN),
			"Better: put the ISP's box into bridge or modem-only mode so that your own router holds the public address directly. Most ISP boxes have that setting; it is often called 'bridge mode', 'modem mode' or 'IP passthrough'.",
			"If the upstream device is not yours to configure -- a landlord's router, a student residence, a shared office -- treat it like carrier-grade NAT and use a relay or IPv6 instead.",
		}
		return res
	case NATSingle:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("One layer of NAT: the internet sees this line as %s.", view4.Public)
		res.Detail = append(res.Detail,
			"That is the ordinary home arrangement. Inbound connections need a port forward on the router, which the external reachability step can confirm.")
		return res
	case NATDirect:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("No NAT: this host holds the public address %s itself.", view4.Public)
		res.Detail = append(res.Detail,
			"There is no router to forward a port on. The only thing between the internet and the service is the local firewall.")
		return res
	default:
		res.Status = StatusWarn
		res.Summary = "How many layers of NAT sit in front of this host could not be determined."
		if perr4 != nil {
			res = res.withErr(perr4)
		} else if perr6 != nil {
			res = res.withErr(perr6)
		}
		res.Fix = []string{
			"Read the WAN or internet address off your router's status page and pass it as --wan-ip=ADDRESS. That single number is what distinguishes an ordinary NAT from a double NAT or carrier-grade NAT.",
			"If the WAN address starts with 100.64. through 100.127., you are behind carrier-grade NAT and no port forward can work.",
		}
		return res
	}
}

// carrierResult builds the carrier-grade NAT verdict. It is the one finding
// where the usual advice is not just unhelpful but impossible, so it says so in
// as many words and then names the three things that actually work.
func carrierResult(res Result, publicV6 netip.Addr, ipv6Works bool, env *Env) Result {
	res.Summary = "This line is behind carrier-grade NAT, so no port forward can ever make it reachable over IPv4."
	res.Detail = append(res.Detail,
		"An address in 100.64.0.0/10 belongs to the ISP's own internal network, not to you. Your line shares one public IPv4 address with many other customers, and the ISP's equipment decides where inbound packets go.",
		"Nothing on your side changes this: not a port forward, not UPnP or NAT-PMP, not a different router, not disabling the firewall. Inbound IPv4 connections are dropped before they ever reach your line.",
		"The tell-tale sign is a router whose WAN address looks private but is not one of the familiar 192.168/10./172.16 ranges.")

	res.Fix = []string{
		"Ask the ISP to move you off CGNAT and give you a public IPv4 address. Many will do it for free on request; some charge a small monthly fee. The words that work are \"please give me a public IPv4 address, not CGNAT\".",
		"Or reach the service over IPv6, which has no carrier NAT at all: publish an AAAA record and allow the port inbound in the router's IPv6 firewall. IPv6 has no port forwarding, only a firewall rule.",
		"Or use a relay, where the connection is made outbound from your side and met in the middle: a wireguard tunnel to a cheap VPS you control, Tailscale/headscale with Funnel, or Cloudflare Tunnel.",
		"Do not spend another evening on port forwarding, UPnP, or a new router. None of them can change what the carrier does.",
	}

	if ipv6Works {
		res.Status = StatusWarn
		res.Summary = "This line is behind carrier-grade NAT: IPv4 can never accept inbound connections, but this host has working IPv6."
		res.Detail = append(res.Detail,
			fmt.Sprintf("IPv6 is intact: the internet sees this host as %s, which is its own address rather than a translated one. Clients with IPv6 can reach the service; clients on IPv4-only networks cannot.", publicV6))
		return res
	}
	res.Status = StatusFail
	if len(env.State.GlobalV6) > 0 {
		res.Detail = append(res.Detail,
			fmt.Sprintf("This host does have a globally routable IPv6 address (%s), so the IPv6 route out is worth trying first: only the router's IPv6 firewall stands in the way.", joinAddrs(env.State.GlobalV6)))
	}
	return res
}

func natFacts(v NATView, sit NATSituation) map[string]any {
	f := map[string]any{"situation": string(sit)}
	if v.Egress.IsValid() {
		f["egress"] = v.Egress.String()
		f["egress_class"] = string(netprobe.Classify(v.Egress))
	}
	if v.WAN.IsValid() {
		f["wan"] = v.WAN.String()
		f["wan_class"] = string(netprobe.Classify(v.WAN))
	}
	if v.Public.IsValid() {
		f["public"] = v.Public.String()
		f["public_class"] = string(netprobe.Classify(v.Public))
	}
	return f
}

// egressAddr asks the kernel which source address it would use to reach the
// internet. It sends no packets; it only makes a routing decision.
func egressAddr(ctx context.Context, env *Env, network string) netip.Addr {
	if env.Egress == nil {
		return netip.Addr{}
	}
	cctx, cancel := context.WithTimeout(ctx, env.timeout())
	defer cancel()
	addr, err := env.Egress.EgressAddr(cctx, network)
	if err != nil {
		return netip.Addr{}
	}
	return unmap(addr)
}

func addrLine(label string, a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return label + ": " + a.String()
}

func sourceSuffix(p netprobe.PublicAddr) string {
	if !p.Addr.IsValid() || p.Source == "" {
		return ""
	}
	return " (reported by " + p.Source + ")"
}
