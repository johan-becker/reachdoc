package checks

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// PortMappingDiscovery asks the router whether it offers automatic port
// mapping, and whether it already forwards the port being diagnosed.
//
// It answers the question a port checker cannot: not "is the port open" but
// "does the router think it forwards this port, and to which machine". The
// three answers that matter are all different situations with different fixes:
// the router has the mapping and it points somewhere else, the router speaks
// the protocol and holds no mapping at all, and the router has the protocol
// switched off.
//
// Nothing here changes the router. Every protocol operation reachdoc issues is
// read-only, which is why this check can be on by default.
func PortMappingDiscovery() Check {
	return New("port_mapping", "Automatic port mapping", runPortMapping)
}

func runPortMapping(ctx context.Context, env *Env) Result {
	port := env.Target.Port
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is somewhere else, so a mapping on this network's router would not be the one that matters.", env.Target.Host))
	}
	if env.PortMapper == nil {
		return skip("No port-mapping discoverer was configured.")
	}
	if env.State.NATv4 == NATDirect {
		return skip("This host holds the public address itself, so there is no router forwarding anything.").
			withDetail("Automatic port mapping only exists to punch a hole through a NAT. Without one, the local firewall is the only thing in the way.")
	}

	cctx, cancel := context.WithTimeout(ctx, portMapBudget(env))
	defer cancel()
	supports, err := env.PortMapper.Discover(cctx, env.State.Gateways, port, "tcp")
	if err != nil || len(supports) == 0 {
		return warn("No automatic port-mapping protocol could be queried on this network.").
			withDetail(
				"Neither NAT-PMP, PCP nor UPnP answered, so whether the router forwards this port has to be read off its own configuration page.",
				"This says nothing about whether a forward exists: a static one configured by hand works perfectly well without any of these protocols.").
			withFix(manualForwardFix(env, port)...).
			withFact("services", []string{}).
			withErr(err)
	}

	var (
		detail    []string
		available []netprobe.PortMapSupport
		refused   []netprobe.PortMapSupport
		mapping   *netprobe.PortMapping
		router    netip.Addr
		facts     = map[string]any{}
		services  []string
	)
	for _, sup := range supports {
		services = append(services, string(sup.Service))
		entry := map[string]any{"available": sup.Available}
		switch {
		case sup.Refused:
			entry["refused"] = true
			refused = append(refused, sup)
			detail = append(detail, fmt.Sprintf("%s: the router speaks it and has it switched off.", sup.Service))
		case sup.Available:
			available = append(available, sup)
			detail = append(detail, fmt.Sprintf("%s: answered from %s.", sup.Service, sup.Router))
		default:
			detail = append(detail, fmt.Sprintf("%s: no answer.", sup.Service))
		}
		if sup.ExternalIP.IsValid() {
			entry["external_ip"] = sup.ExternalIP.String()
			if !router.IsValid() {
				router = sup.ExternalIP
			}
			detail = append(detail, fmt.Sprintf("%s reports the router's external address as %s.", sup.Service, sup.ExternalIP))
		}
		if sup.Mapping != nil {
			entry["mapping"] = sup.Mapping.String()
			if mapping == nil {
				m := *sup.Mapping
				mapping = &m
			}
		}
		if sup.TableReadable {
			entry["table_readable"] = true
		}
		for _, note := range sup.Notes {
			detail = append(detail, "  "+note)
		}
		if sup.Err != "" {
			detail = append(detail, "  "+sup.Err)
			entry["error"] = sup.Err
		}
		facts[string(sup.Service)] = entry
	}
	facts["services"] = services

	res := Result{Detail: detail, Facts: facts}
	if router.IsValid() {
		res = res.withDetail(routerAddressNote(env, router)...)
	}

	switch {
	case mapping != nil:
		return mappedResult(res, env, *mapping, port)
	case len(available) > 0 && tableWasReadable(available):
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The router offers automatic port mapping and holds no mapping for TCP port %d.", port)
		res = res.withDetail(
			"That is the fixable version of an unreachable service: the router is willing to forward, it has simply never been asked to forward this port.",
			"A static forward configured by hand in the router's web interface is usually listed here too, so an empty answer normally means there is no forward at all. Some routers keep the two lists apart; --external is what settles it from outside.")
		res.Fix = manualForwardFix(env, port)
		return res
	case len(refused) > 0:
		res.Status = StatusWarn
		res.Summary = "The router speaks automatic port mapping but has it switched off, so nothing can open a port by asking."
		res = res.withDetail("This is a setting, not a fault. It is also a perfectly defensible one: automatic mapping lets any program on the LAN open a port to the internet without being asked.")
		res.Fix = append([]string{
			"Either turn the feature on in the router (it is usually called UPnP, \"Allow applications to set up port forwarding\" or NAT-PMP),",
		}, manualForwardFix(env, port)...)
		return res
	case len(available) > 0:
		res.Status = StatusPass
		res.Summary = "The router answers automatic port mapping, but cannot say whether this port is forwarded."
		res = res.withDetail("NAT-PMP and PCP can create a mapping but cannot list existing ones, and this router did not answer UPnP, which is the only one of the three that can. Whether the forward exists has to come from the router's own page or from an outside probe.")
		res.Fix = manualForwardFix(env, port)
		return res
	default:
		res.Status = StatusWarn
		res.Summary = "No automatic port-mapping protocol answered on this network."
		res = res.withDetail(
			"Nothing replied to NAT-PMP, PCP or UPnP. Many routers ship with all three off, and some networks -- student residences, offices, hotels -- deliberately do not offer them.",
			"This says nothing about whether a forward exists: a static one configured by hand works perfectly well without any of these protocols.")
		res.Fix = manualForwardFix(env, port)
		return res
	}
}

// portMapBudget sizes the whole discovery so that no protocol can spend
// another's share of it.
//
// The three protocols are probed one after another, and every one of them can
// meet a router that simply never answers. One timeout covers the SSDP search
// and the router's HTTP conversation that follows it; one more covers each
// IPv4 gateway's pair of UDP exchanges. A single fixed budget cut the last
// protocol off entirely on a host with two default routes.
func portMapBudget(env *Env) time.Duration {
	budget := env.timeout() * 2
	for _, gw := range env.State.Gateways {
		if gw.Addr.Unmap().Is4() {
			budget += env.timeout()
		}
	}
	return budget
}

// mappedResult judges a mapping the router actually reported. The interesting
// case is a mapping that points at a machine that is not this one, which is
// what a DHCP lease that moved looks like from here.
func mappedResult(res Result, env *Env, m netprobe.PortMapping, port int) Result {
	res = res.withDetail("The router reports: " + m.String())
	switch {
	case !m.Enabled:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The router holds a mapping for TCP port %d but has it disabled.", port)
		res.Fix = []string{
			"Enable the existing forward in the router's port-forwarding page, or delete it and add it again.",
		}
		return res
	case m.InternalAddr.IsValid() && len(env.State.LANAddrs) > 0 && !hasAddr(env.State.LANAddrs, m.InternalAddr):
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The router forwards TCP port %d to %s, which is not this machine.", port, m.InternalAddr)
		res = res.withDetail(
			fmt.Sprintf("This host's addresses are %s. Inbound connections are being delivered to another machine on the LAN, which will refuse them or answer with something else entirely.", joinAddrs(env.State.LANAddrs)),
			"The usual cause is a DHCP lease that moved: the forward was set up when this host held a different address, and something else holds it now.")
		res.Fix = []string{
			fmt.Sprintf("Point the forward at %s instead, in the router's port-forwarding page.", internalTarget(env)),
			"Then give this host a DHCP reservation, so its address cannot move again and quietly break the forward.",
		}
		return res
	case m.InternalPort != 0 && m.InternalPort != port:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The router forwards external TCP port %d to internal port %d, not %d.", m.ExternalPort, m.InternalPort, port)
		res = res.withDetail("Differing external and internal ports are legitimate, but the service being diagnosed listens on the internal port, so this forward reaches something else.")
		res.Fix = []string{
			fmt.Sprintf("Change the forward's internal port to %d, or diagnose the port the forward actually points at: reachdoc --port %d %s", port, m.InternalPort, env.Target.Host),
		}
		return res
	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The router forwards TCP port %d to this host.", port)
		res = res.withDetail("The forward exists and points here. Whether packets actually arrive is what the external step proves; this only proves the router intends to deliver them.")
		return res
	}
}

// routerAddressNote compares the address the router thinks it has with the
// address the internet reports, because a disagreement is a second layer of
// NAT and a carrier-grade address here is the end of the road for forwarding.
func routerAddressNote(env *Env, router netip.Addr) []string {
	var out []string
	if netprobe.IsCGNAT(router) {
		out = append(out,
			fmt.Sprintf("The router's own external address %s is inside 100.64.0.0/10, the carrier-grade NAT range. A mapping on this router forwards a port that the internet cannot reach in the first place.", router))
		return out
	}
	public := env.State.PublicV4.Addr
	if public.IsValid() && router.IsValid() && router != public {
		out = append(out,
			fmt.Sprintf("The router believes its external address is %s, while the internet sees %s. Something upstream is translating as well, so a forward on this router alone is not enough.", router, public))
	}
	return out
}

func tableWasReadable(supports []netprobe.PortMapSupport) bool {
	for _, sup := range supports {
		if sup.TableReadable {
			return true
		}
	}
	return false
}

func hasAddr(addrs []netip.Addr, want netip.Addr) bool {
	for _, a := range addrs {
		if a.Unmap() == want.Unmap() {
			return true
		}
	}
	return false
}

// manualForwardFix is the advice that applies whenever the port has to be
// forwarded by hand, which is most of the time.
func manualForwardFix(env *Env, port int) []string {
	host := internalTarget(env)
	fix := []string{
		fmt.Sprintf("Open the router's port-forwarding page and add: external TCP %d -> %s port %d.", port, host, port),
		"Give this host a DHCP reservation at the same time. A forward that points at an address the host no longer holds is the second most common cause of this whole problem.",
	}
	if env.State.NATv4 == NATCarrier {
		fix = append(fix, "On this line none of that can work over IPv4: the NAT step found carrier-grade NAT. See its advice instead.")
	}
	if len(env.State.GlobalV6) > 0 {
		fix = append(fix, fmt.Sprintf("IPv6 needs no forward at all: allow inbound TCP %d to %s in the router's IPv6 firewall.", port, env.State.GlobalV6[0]))
	}
	return fix
}
