package netprobe

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
)

// MTUReading is what the host's routing table says about the size of a packet
// on the way to one destination.
type MTUReading struct {
	// Interface is the interface the route leaves by, "" when unknown.
	Interface string
	// RouteMTU is the MTU the routing table holds for this destination, which
	// is the interface MTU until path MTU discovery lowers it. 0 means the
	// routing table reported none.
	RouteMTU int
	// LinkMTU is the MTU of the interface the route leaves by, where the
	// platform reports that but holds no route MTU of its own -- Windows.
	//
	// It is deliberately not RouteMTU. A link MTU read as a route MTU below
	// the interface MTU reads as a cached path MTU discovery, which is a claim
	// that something upstream rejected a full-size packet, and no such thing
	// happened.
	LinkMTU int
	// Source names the command the reading came from, for the report.
	Source string
}

// PathMTUReader reads the routing table's view of the path to an address.
//
// reachdoc cannot measure a path MTU itself: doing that means sending
// don't-fragment packets of decreasing size, which needs a raw socket or a
// platform-specific socket option, and this program has neither build tags nor
// privileges. What it can do is read what the kernel already knows -- the
// interface MTU, and any smaller MTU path MTU discovery has cached for a route
// -- and explain what those numbers mean.
type PathMTUReader interface {
	Read(ctx context.Context, addr netip.Addr) (MTUReading, error)
}

// SystemPathMTU is the production PathMTUReader.
type SystemPathMTU struct {
	Cmd  Commander
	GOOS string
}

// NewSystemPathMTU returns a PathMTUReader for the current host.
func NewSystemPathMTU(cmd Commander) *SystemPathMTU {
	return &SystemPathMTU{Cmd: cmd, GOOS: runtime.GOOS}
}

func (s *SystemPathMTU) Read(ctx context.Context, addr netip.Addr) (MTUReading, error) {
	if s.Cmd == nil || !addr.IsValid() {
		return MTUReading{}, ErrNotSupported
	}
	goos := s.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	target := addr.Unmap().WithZone("").String()

	switch goos {
	case "linux", "android":
		out, err := s.run(ctx, "ip", "route", "get", target)
		if err != nil {
			return MTUReading{}, err
		}
		iface, mtu := ParseIPRouteGet(out)
		return MTUReading{Interface: iface, RouteMTU: mtu, Source: "ip route get " + target}, nil
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		args := []string{"-n", "get"}
		if addr.Is6() {
			args = append(args, "-inet6")
		}
		args = append(args, target)
		out, err := s.run(ctx, "route", args...)
		if err != nil {
			return MTUReading{}, err
		}
		iface, mtu := ParseRouteGet(out)
		return MTUReading{Interface: iface, RouteMTU: mtu, Source: "route -n get " + target}, nil
	case "windows":
		family := "ipv4"
		if addr.Is6() {
			family = "ipv6"
		}
		// Resolve the route to the destination and report that adapter's own
		// MTU. Windows offers no cached path MTU anywhere in netsh, so
		// RouteMTU stays 0 rather than being filled with a link MTU that the
		// check would then read as evidence of a discovery that never
		// happened.
		routes, err := s.run(ctx, "netsh", "interface", family, "show", "route")
		if err != nil {
			return MTUReading{}, err
		}
		route, ok := BestNetshRoute(ParseNetshRoutes(routes), addr)
		if !ok {
			return MTUReading{}, ErrNotSupported
		}
		list, err := s.run(ctx, "netsh", "interface", family, "show", "interfaces")
		if err != nil {
			return MTUReading{}, err
		}
		ifc, ok := ParseNetshInterfaces(list)[route.Index]
		if !ok {
			return MTUReading{}, ErrNotSupported
		}
		mtu := ifc.MTU
		if mtu > MaxPlausibleMTU {
			// Windows reports the loopback pseudo-interface as 4294967295.
			mtu = 0
		}
		return MTUReading{
			Interface: ifc.Name,
			LinkMTU:   mtu,
			Source:    "netsh interface " + family + " show route",
		}, nil
	default:
		return MTUReading{}, ErrNotSupported
	}
}

func (s *SystemPathMTU) run(ctx context.Context, name string, args ...string) (string, error) {
	if _, err := s.Cmd.LookPath(name); err != nil {
		return "", ErrNotSupported
	}
	data, err := s.Cmd.Run(ctx, name, args...)
	text := string(data)
	if err != nil && strings.TrimSpace(text) == "" {
		return "", err
	}
	return text, nil
}

// ParseIPRouteGet reads the interface and any cached MTU out of the answer to
// "ip route get ADDRESS".
//
// A cached MTU only appears once something has already run into a packet that
// was too big, which is exactly the evidence worth reporting:
//
//	1.1.1.1 via 192.168.1.1 dev enp3s0 src 192.168.1.50 uid 1000
//	    cache expires 594sec mtu 1492
func ParseIPRouteGet(text string) (iface string, mtu int) {
	fields := strings.Fields(text)
	for i, f := range fields {
		switch f {
		case "dev":
			if iface == "" && i+1 < len(fields) {
				iface = fields[i+1]
			}
		case "mtu":
			// "mtu lock 1500" pins the value; the number follows either way.
			j := i + 1
			if j < len(fields) && fields[j] == "lock" {
				j++
			}
			if j < len(fields) {
				if n, err := strconv.Atoi(fields[j]); err == nil {
					mtu = n
				}
			}
		}
	}
	return iface, mtu
}

// ParseRouteGet reads the interface and MTU out of the answer to
// "route -n get ADDRESS" on macOS and the BSDs, where the numbers arrive as a
// column under a header row:
//
//	 interface: en0
//	recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
//	      0         0         0         0         0         0      1500         0
func ParseRouteGet(text string) (iface string, mtu int) {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if name, value, ok := strings.Cut(trimmed, ":"); ok {
			switch strings.TrimSpace(name) {
			case "interface":
				iface = strings.TrimSpace(value)
				continue
			case "mtu":
				if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
					mtu = n
				}
				continue
			}
		}
		// The column form: a header row naming "mtu", then a row of numbers.
		header := strings.Fields(trimmed)
		column := -1
		for j, name := range header {
			if name == "mtu" {
				column = j
				break
			}
		}
		if column < 0 || i+1 >= len(lines) {
			continue
		}
		values := strings.Fields(lines[i+1])
		if len(values) != len(header) || column >= len(values) {
			continue
		}
		if n, err := strconv.Atoi(values[column]); err == nil {
			mtu = n
		}
	}
	return iface, mtu
}

// ParseNetshSubinterfaces reads "netsh interface ipv4 show subinterfaces",
// whose MTU column comes first and whose interface name is the rest of the
// line:
//
//	   MTU  MediaSenseState   Bytes In  Bytes Out  Interface
//	------  ---------------  ---------  ---------  -------------
//	  1500                1     123456      65432  Ethernet
func ParseNetshSubinterfaces(text string) map[string]int {
	out := map[string]int{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 {
			continue
		}
		mtu, err := strconv.Atoi(fields[0])
		if err != nil || mtu <= 0 {
			continue
		}
		name := strings.Join(fields[4:], " ")
		if name == "" {
			continue
		}
		out[name] = mtu
	}
	return out
}

// NetshRoute is one row of "netsh interface ipv4 show route", which is how the
// egress interface for a destination is found on Windows:
//
//	Publish  Type      Met  Prefix                Idx  Gateway/Interface Name
//	-------  --------  ---  --------------------  ---  ----------------------
//	No       Manual    0    0.0.0.0/0             12   192.168.1.1
type NetshRoute struct {
	Prefix netip.Prefix
	Metric int
	Index  int
}

// ParseNetshRoutes reads the route table out of "netsh interface ipvX show
// route".
//
// The columns are read positionally around the prefix rather than by header
// name, because the headings are translated on a localised Windows and the
// prefix is the one field that is recognisable in any language.
func ParseNetshRoutes(text string) []NetshRoute {
	var out []NetshRoute
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		for i, f := range fields {
			prefix, err := netip.ParsePrefix(f)
			if err != nil || i == 0 || i+1 >= len(fields) {
				continue
			}
			metric, err1 := strconv.Atoi(fields[i-1])
			index, err2 := strconv.Atoi(fields[i+1])
			if err1 != nil || err2 != nil {
				continue
			}
			out = append(out, NetshRoute{Prefix: prefix.Masked(), Metric: metric, Index: index})
			break
		}
	}
	return out
}

// BestNetshRoute picks the route a packet to addr would take: the longest
// prefix that contains it, and among equals the lowest metric.
//
// That is what the routing table does, and it is the whole point of asking:
// "the smallest MTU on this host" is a different question with a different
// answer, and on any machine running WireGuard or Tailscale the two disagree.
func BestNetshRoute(routes []NetshRoute, addr netip.Addr) (NetshRoute, bool) {
	var best NetshRoute
	found := false
	for _, r := range routes {
		if !r.Prefix.Contains(addr) {
			continue
		}
		switch {
		case !found,
			r.Prefix.Bits() > best.Prefix.Bits(),
			r.Prefix.Bits() == best.Prefix.Bits() && r.Metric < best.Metric:
			best, found = r, true
		}
	}
	return best, found
}

// NetshInterface is one row of "netsh interface ipvX show interfaces":
//
//	Idx     Met         MTU          State                Name
//	---  ----------  ----------  ------------  -------------------------
//	 12          25        1500  connected     Ethernet
type NetshInterface struct {
	Index int
	MTU   int
	State string
	Name  string
}

// ParseNetshInterfaces indexes the adapters by the interface index the route
// table names them with.
func ParseNetshInterfaces(text string) map[int]NetshInterface {
	out := map[int]NetshInterface{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 {
			continue
		}
		index, err1 := strconv.Atoi(fields[0])
		mtu, err3 := strconv.Atoi(fields[2])
		if _, err2 := strconv.Atoi(fields[1]); err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		out[index] = NetshInterface{
			Index: index,
			MTU:   mtu,
			State: fields[3],
			Name:  strings.Join(fields[4:], " "),
		}
	}
	return out
}

// SmallestSubinterfaceMTU picks the smallest real MTU on the host. Windows
// reports the loopback pseudo-interface with an MTU of 4294967295, which is
// excluded along with anything else above the jumbo-frame ceiling.
//
// It answers "what is the smallest MTU on this machine", which is not the
// same question as "how big may a packet to this destination be" and must not
// be reported as the answer to it: any tunnel adapter that is merely up --
// WireGuard at 1420, Tailscale at 1280, a Hyper-V switch -- wins over the real
// egress. Read uses the route table for that.
func SmallestSubinterfaceMTU(mtus map[string]int) (name string, mtu int) {
	for candidate, value := range mtus {
		if value <= 0 || value > MaxPlausibleMTU {
			continue
		}
		if strings.Contains(strings.ToLower(candidate), "loopback") {
			continue
		}
		if mtu == 0 || value < mtu || (value == mtu && candidate < name) {
			name, mtu = candidate, value
		}
	}
	return name, mtu
}

// MaxPlausibleMTU is the largest MTU reachdoc treats as a real link MTU. Jumbo
// frames stop at 9216; anything above that is a pseudo-interface.
const MaxPlausibleMTU = 9216

// MinIPv6MTU is the smallest MTU IPv6 permits on any link (RFC 8200).
const MinIPv6MTU = 1280

// TCP and IP header sizes, for turning an MTU into the MSS it implies.
const (
	tcpHeader  = 20
	ipv4Header = 20
	ipv6Header = 40
)

// MSSFor returns the TCP maximum segment size an MTU implies: the MTU less the
// IP and TCP headers. It is the number a router's MSS clamp has to match.
func MSSFor(mtu int, v6 bool) int {
	header := ipv4Header
	if v6 {
		header = ipv6Header
	}
	mss := mtu - header - tcpHeader
	if mss < 0 {
		return 0
	}
	return mss
}

// DescribeMTU names the link an MTU belongs to. The numbers are the ones that
// show up in real self-hosting, and the reason to name them is that "1492"
// means "PPPoE" to about one reader in fifty.
func DescribeMTU(mtu int) string {
	switch {
	case mtu <= 0:
		return ""
	case mtu >= 9000:
		return "jumbo frames"
	case mtu == 1500:
		return "an ordinary ethernet link"
	case mtu == 1492:
		return "PPPoE, the classic DSL encapsulation: 1500 less the 8 bytes PPPoE adds"
	case mtu == 1480:
		return "a 6in4 or IPIP tunnel: 1500 less a 20 byte IPv4 header"
	case mtu == 1472:
		return "a GRE tunnel, or PPPoE carried over one"
	case mtu == 1460:
		return "a link that already carries 40 bytes of somebody else's headers, often a cloud provider's network"
	case mtu == 1420:
		return "a WireGuard tunnel"
	case mtu == 1400 || mtu == 1380:
		return "a VPN tunnel"
	case mtu == MinIPv6MTU:
		return "the IPv6 minimum, which some mobile and tunnelled links fall back to"
	case mtu > 1500:
		return fmt.Sprintf("a link with an MTU of %d, larger than ethernet's 1500", mtu)
	default:
		return fmt.Sprintf("a link that carries %d bytes less than ethernet's 1500", 1500-mtu)
	}
}
