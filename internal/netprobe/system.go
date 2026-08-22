package netprobe

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"time"
)

// SystemDialer is the production Dialer.
type SystemDialer struct {
	Dialer *net.Dialer
}

// NewSystemDialer returns a Dialer that never follows the system proxy and does
// not reuse connections.
func NewSystemDialer() SystemDialer {
	return SystemDialer{Dialer: &net.Dialer{}}
}

func (s SystemDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := s.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	return d.DialContext(ctx, network, address)
}

// SystemInterfaces is the production InterfaceLister.
type SystemInterfaces struct{}

func (SystemInterfaces) Interfaces() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifaces))
	for _, ifc := range ifaces {
		entry := Interface{
			Name:         ifc.Name,
			Index:        ifc.Index,
			Up:           ifc.Flags&net.FlagUp != 0,
			Loopback:     ifc.Flags&net.FlagLoopback != 0,
			PointToPoint: ifc.Flags&net.FlagPointToPoint != 0,
			HardwareAddr: ifc.HardwareAddr.String(),
			MTU:          ifc.MTU,
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			// An interface can disappear between the listing and the query;
			// report what we have rather than failing the whole enumeration.
			out = append(out, entry)
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, _ := ipnet.Mask.Size()
			entry.Addrs = append(entry.Addrs, netip.PrefixFrom(addr, ones))
		}
		out = append(out, entry)
	}
	return out, nil
}

// SystemEgress is the production EgressAddrer.
//
// It "connects" a UDP socket to a documentation address (RFC 5737 / RFC 3849).
// Connecting a UDP socket sends no packets at all; it only makes the kernel
// pick the route and therefore the source address it would use to reach the
// internet. That source address is the LAN-side half of the NAT comparison.
type SystemEgress struct{}

func (SystemEgress) EgressAddr(ctx context.Context, network string) (netip.Addr, error) {
	target := "192.0.2.1:9"
	if network == "udp6" {
		target = "[2001:db8::1]:9"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, target)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, ErrNotSupported
	}
	addr, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, ErrNotSupported
	}
	return addr.Unmap().WithZone(""), nil
}

// UDPSourceAddr is the production SourceAddrer.
//
// It "connects" a UDP socket to the destination, which sends no packet at all:
// it only makes the kernel pick the route, and with the route the source
// address that route implies. That is the address PCP's ANNOUNCE has to carry,
// and it is not the gateway's.
type UDPSourceAddr struct{}

func (UDPSourceAddr) SourceAddr(ctx context.Context, dst netip.AddrPort) (netip.Addr, error) {
	if !dst.Addr().IsValid() {
		return netip.Addr{}, ErrNotSupported
	}
	network := "udp6"
	if dst.Addr().Unmap().Is4() {
		network = "udp4"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, dst.String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, ErrNotSupported
	}
	addr, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, ErrNotSupported
	}
	return addr.Unmap().WithZone(""), nil
}

// ExecCommander is the production Commander.
type ExecCommander struct{}

func (ExecCommander) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (ExecCommander) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Firewall tools write the interesting parts to stderr when they are unhappy
	// (for example "You need to be root"), so keep both streams.
	return cmd.CombinedOutput()
}

// DefaultCommandTimeout bounds any local command reachdoc shells out to.
const DefaultCommandTimeout = 3 * time.Second
