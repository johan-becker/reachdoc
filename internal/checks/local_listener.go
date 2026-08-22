package checks

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// BindScope says which interfaces a service's listening socket covers.
type BindScope string

const (
	// BindUnknown means the scope could not be determined.
	BindUnknown BindScope = "unknown"
	// BindNone means nothing is listening on the port at all.
	BindNone BindScope = "none"
	// BindLoopback means the socket only accepts connections from this machine.
	BindLoopback BindScope = "loopback"
	// BindWildcard means the socket accepts connections on every interface.
	BindWildcard BindScope = "wildcard"
	// BindSpecific means the socket is bound to one particular address.
	BindSpecific BindScope = "specific"
)

// LocalListener checks whether anything is listening on the target port and,
// crucially, on which interface.
func LocalListener() Check {
	return New("local_listener", "Local listener", runLocalListener)
}

func runLocalListener(ctx context.Context, env *Env) Result {
	port := env.Target.Port

	if local, known := targetIsThisHost(env); known && !local {
		env.State.Bind = BindUnknown
		return skip(fmt.Sprintf("%s is not an address of this machine, so its listening sockets cannot be inspected from here.", env.Target.Host)).
			withDetail("Run reachdoc on the machine that serves the service to check the local steps.").
			withFact("port", port)
	}

	if env.Listeners == nil {
		return probeLocally(ctx, env, "No way to enumerate listening sockets was configured.")
	}

	listeners, err := env.Listeners.Listeners(ctx)
	if err != nil {
		return probeLocally(ctx, env, fmt.Sprintf("Listening sockets could not be enumerated (%v).", err)).withErr(err)
	}
	env.State.Listeners = listeners

	var matching []netprobe.Listener
	for _, l := range listeners {
		if int(l.Addr.Port()) == port {
			matching = append(matching, l)
		}
	}

	source := env.Listeners.Source()
	if len(matching) == 0 {
		env.State.Bind = BindNone
		return fail(fmt.Sprintf("Nothing is listening on TCP port %d on this machine.", port)).
			withDetail(
				fmt.Sprintf("Checked every listening TCP socket via %s; %d sockets are listening, none of them on port %d.", source, len(listeners), port),
				otherPortsHint(listeners, port),
			).
			withFix(
				"Start the service, and confirm it really uses this port (the port in its config is the one that counts, not the one in the documentation).",
				"If it runs under systemd: systemctl status <service> and journalctl -u <service> -n 50 will usually show a bind error.",
				fmt.Sprintf("If it runs in Docker, the port must be published to the host: docker run -p %d:%d ... . Without -p the container port is invisible from outside the container.", port, port),
			).
			withFact("port", port).
			withFact("bind_scope", string(BindNone)).
			withFact("source", source).
			withFact("listening_socket_count", len(listeners))
	}

	scope, addrs := classifyBind(matching)
	env.State.Bind = scope
	env.State.ListenAddrs = addrs

	res := Result{
		Facts: map[string]any{
			"port":       port,
			"bind_scope": string(scope),
			"source":     source,
			"listeners":  describeListeners(matching),
		},
	}

	switch scope {
	case BindLoopback:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Port %d is bound to loopback only, so nothing outside this machine can reach it.", port)
		res.Detail = []string{
			"Found: " + strings.Join(describeListeners(matching), ", "),
			"A socket bound to 127.0.0.1 or ::1 accepts connections from this machine and from nothing else: not from another machine on your LAN, and not from the internet.",
			"This is the most common self-hosting mistake by a wide margin. No port forward, firewall rule or DNS record can work around it, because the packets never leave the loopback interface.",
		}
		res.Fix = []string{
			"Change the service's listen address from 127.0.0.1 to 0.0.0.0 (all IPv4 interfaces) or :: (all interfaces), then restart it. The setting is usually called bind, bind_address, listen, listen_address, host or HTTP_HOST.",
			fmt.Sprintf("Docker publishes to loopback when the host address is given explicitly: -p 127.0.0.1:%d:%d only listens locally. Use -p %d:%d instead.", port, port, port, port),
			"If binding to loopback is deliberate (the usual reason is that a reverse proxy sits in front), point reachdoc at the reverse proxy's port instead: that is the port the outside world actually connects to.",
		}
	case BindWildcard:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("Port %d is listening on all interfaces.", port)
		res.Detail = []string{"Found: " + strings.Join(describeListeners(matching), ", ")}
		if onlyV6Wildcard(matching) {
			res.Detail = append(res.Detail,
				"The socket is bound to :: (IPv6 wildcard). On Linux that also accepts IPv4 connections unless net.ipv6.bindv6only is set to 1; on some other systems it does not.")
		}
	case BindSpecific:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("Port %d is listening on %s.", port, joinAddrs(addrs))
		res.Detail = []string{
			"Found: " + strings.Join(describeListeners(matching), ", "),
			"That works, but it is bound to one specific address rather than to all interfaces.",
		}
		res.Fix = []string{
			"If this address comes from DHCP, the service will fail to start after the address changes. Either reserve the address on the router or bind to 0.0.0.0 instead.",
		}
	default:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("Port %d is listening, but the bind address could not be classified.", port)
		res.Detail = []string{"Found: " + strings.Join(describeListeners(matching), ", ")}
	}
	return res
}

// classifyBind reduces a set of listening sockets on one port to a single
// scope. Wildcard wins over everything: if any socket is bound to 0.0.0.0 or
// ::, the service is reachable on every interface regardless of the others.
func classifyBind(listeners []netprobe.Listener) (BindScope, []netip.Addr) {
	var addrs []netip.Addr
	var wildcard, loopback, specific bool
	for _, l := range listeners {
		a := l.Addr.Addr().Unmap()
		addrs = append(addrs, a)
		switch {
		case netprobe.IsWildcard(a):
			wildcard = true
		case a.IsLoopback():
			loopback = true
		default:
			specific = true
		}
	}
	switch {
	case wildcard:
		return BindWildcard, addrs
	case specific:
		return BindSpecific, addrs
	case loopback:
		return BindLoopback, addrs
	default:
		return BindUnknown, addrs
	}
}

func onlyV6Wildcard(listeners []netprobe.Listener) bool {
	sawV6Wildcard := false
	for _, l := range listeners {
		a := l.Addr.Addr().Unmap()
		if !netprobe.IsWildcard(a) {
			continue
		}
		if a.Is4() {
			return false
		}
		sawV6Wildcard = true
	}
	return sawV6Wildcard
}

func describeListeners(listeners []netprobe.Listener) []string {
	out := make([]string, 0, len(listeners))
	for _, l := range listeners {
		s := l.Addr.String()
		switch {
		case l.Process != "" && l.PID != 0:
			s += fmt.Sprintf(" (%s, pid %d)", l.Process, l.PID)
		case l.PID != 0:
			s += fmt.Sprintf(" (pid %d)", l.PID)
		}
		out = append(out, s)
	}
	return out
}

// otherPortsHint points at neighbouring ports, because "the service is up but
// on a different port than you think" is the usual cause of an empty result.
func otherPortsHint(listeners []netprobe.Listener, port int) string {
	var near []string
	for _, l := range listeners {
		p := int(l.Addr.Port())
		if p == port {
			continue
		}
		if p >= port-10 && p <= port+10 {
			near = append(near, l.Addr.String())
		}
	}
	if len(near) == 0 {
		return ""
	}
	sort.Strings(near)
	return "Something is listening on a nearby port, which may be the service on a port you did not expect: " + strings.Join(near, ", ")
}

func joinAddrs(addrs []netip.Addr) string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return strings.Join(out, ", ")
}

// probeLocally is the fallback for hosts where listening sockets cannot be
// enumerated: connect to the port on loopback and see what happens. It cannot
// tell a wildcard bind from a loopback-only one, so it never reports a pass.
func probeLocally(ctx context.Context, env *Env, why string) Result {
	port := env.Target.Port
	if env.Dialer == nil {
		env.State.Bind = BindUnknown
		return warn(why).
			withDetail("Without a way to look at local sockets, this step cannot say anything.").
			withFact("port", port).
			withFact("bind_scope", string(BindUnknown))
	}

	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	outcome, _, _ := probeAddr(ctx, env, loopback, port)
	if outcome == netprobe.OutcomeConnected {
		env.State.Bind = BindUnknown
		return warn(fmt.Sprintf("Something is listening on port %d, but which interfaces it covers could not be determined.", port)).
			withDetail(
				why,
				fmt.Sprintf("A connection to 127.0.0.1:%d succeeded, so the service itself is running.", port),
				"Whether it is bound to loopback only or to all interfaces is decided by the LAN reachability step below.",
			).
			withFix("Run reachdoc with enough privileges to list sockets, or install lsof, for a definite answer.").
			withFact("port", port).
			withFact("bind_scope", string(BindUnknown)).
			withFact("loopback_probe", string(outcome))
	}

	env.State.Bind = BindNone
	return fail(fmt.Sprintf("Nothing accepted a connection on port %d on this machine.", port)).
		withDetail(why, fmt.Sprintf("A connection to 127.0.0.1:%d %s.", port, outcome.Describe())).
		withFix(
			"Start the service and confirm which port it actually listens on.",
			fmt.Sprintf("If it runs in Docker, publish the port to the host: docker run -p %d:%d ...", port, port),
		).
		withFact("port", port).
		withFact("bind_scope", string(BindNone)).
		withFact("loopback_probe", string(outcome))
}

// addrPort renders an address and port the way anything that connects to them
// writes it, which means bracketing an IPv6 literal. Printing a bare
// fd00::1:8096 would be read as an address, not as an address and a port.
func addrPort(a netip.Addr, port int) string {
	return netip.AddrPortFrom(a, uint16(port)).String()
}

// hostPort does the same for a host that may be a name or an address literal.
func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// probeAddr opens and closes a TCP connection to addr:port using the address
// family the address requires.
func probeAddr(ctx context.Context, env *Env, addr netip.Addr, port int) (netprobe.DialOutcome, time.Duration, error) {
	network := "tcp4"
	if addr.Is6() && !addr.Is4In6() {
		network = "tcp6"
	}
	return netprobe.ProbeTCP(ctx, env.Dialer, network, addrPort(addr, port), env.timeout(), env.Now)
}

// targetIsThisHost reports whether the target address belongs to this machine,
// and whether that could be determined at all. A hostname target is assumed to
// be local, because reachdoc is meant to be run on the host that serves it.
func targetIsThisHost(env *Env) (local, known bool) {
	if !env.Target.IsIP() {
		return true, false
	}
	addr := env.Target.IP.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return true, true
	}
	if env.Interfaces == nil {
		return true, false
	}
	ifaces, err := env.Interfaces.Interfaces()
	if err != nil {
		return true, false
	}
	for _, ifc := range ifaces {
		for _, p := range ifc.Addrs {
			if p.Addr().Unmap() == addr {
				return true, true
			}
		}
	}
	return false, true
}
