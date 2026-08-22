package netprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
)

// SystemGateways discovers default routes: /proc/net/route plus "ip -6 route"
// on Linux, "netstat -rn" on macOS and the BSDs, "route print" on Windows.
type SystemGateways struct {
	Cmd      Commander
	ReadFile func(string) ([]byte, error)
	GOOS     string
}

// NewSystemGateways returns a GatewayFinder for the current host.
func NewSystemGateways(cmd Commander) *SystemGateways {
	return &SystemGateways{Cmd: cmd, ReadFile: os.ReadFile, GOOS: runtime.GOOS}
}

func (s *SystemGateways) DefaultGateways(ctx context.Context) ([]Gateway, error) {
	goos := s.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	readFile := s.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}

	var found []Gateway
	var lastErr error

	if goos == "linux" {
		if data, err := readFile("/proc/net/route"); err == nil {
			gws, err := ParseProcNetRoute(data)
			if err != nil {
				lastErr = err
			}
			found = append(found, gws...)
		} else {
			lastErr = err
		}
		if s.Cmd != nil {
			if _, err := s.Cmd.LookPath("ip"); err == nil {
				if out, err := s.Cmd.Run(ctx, "ip", "-6", "route", "show", "default"); err == nil {
					gws, _ := ParseIPRouteDefault(out)
					found = append(found, gws...)
				}
			}
		}
		if len(found) > 0 {
			return dedupeGateways(found), nil
		}
	}

	if s.Cmd == nil {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, ErrNotSupported
	}

	type strategy struct {
		binary string
		args   []string
		parse  func([]byte) ([]Gateway, error)
	}
	var strategies []strategy
	switch goos {
	case "windows":
		strategies = []strategy{{"route", []string{"print"}, ParseWindowsRoutePrint}}
	default:
		strategies = []strategy{{"netstat", []string{"-rn"}, ParseNetstatRoutesBSD}}
	}
	for _, st := range strategies {
		if _, err := s.Cmd.LookPath(st.binary); err != nil {
			lastErr = err
			continue
		}
		out, err := s.Cmd.Run(ctx, st.binary, st.args...)
		if err != nil && len(bytes.TrimSpace(out)) == 0 {
			lastErr = err
			continue
		}
		gws, err := st.parse(out)
		if err != nil {
			lastErr = err
			continue
		}
		found = append(found, gws...)
		if len(found) > 0 {
			return dedupeGateways(found), nil
		}
	}
	if len(found) > 0 {
		return dedupeGateways(found), nil
	}
	if lastErr == nil {
		lastErr = ErrNotSupported
	}
	return nil, lastErr
}

func dedupeGateways(in []Gateway) []Gateway {
	seen := map[string]bool{}
	out := make([]Gateway, 0, len(in))
	for _, g := range in {
		if !g.Addr.IsValid() || g.Addr.IsUnspecified() {
			continue
		}
		key := g.Addr.String() + "%" + g.Interface
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, g)
	}
	return out
}

// rtfGateway is the RTF_GATEWAY flag in /proc/net/route.
const rtfGateway = 0x0002

// ParseProcNetRoute reads Linux's /proc/net/route and returns the IPv4 default
// gateways. Addresses there are little-endian hex.
func ParseProcNetRoute(data []byte) ([]Gateway, error) {
	var out []Gateway
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 4 || strings.EqualFold(fields[0], "Iface") {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		var flags int
		if _, err := fmt.Sscanf(fields[3], "%x", &flags); err != nil {
			continue
		}
		if flags&rtfGateway == 0 {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		reverse(raw)
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			continue
		}
		out = append(out, Gateway{Addr: addr, Interface: fields[0]})
	}
	return out, sc.Err()
}

// ParseIPRouteDefault reads "ip -6 route show default" or "ip route show
// default": lines of the form "default via ADDR dev IFACE ...".
func ParseIPRouteDefault(data []byte) ([]Gateway, error) {
	var out []Gateway
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		var gw Gateway
		for i := 0; i < len(fields)-1; i++ {
			switch fields[i] {
			case "via":
				if addr, err := netip.ParseAddr(stripZone(fields[i+1])); err == nil {
					gw.Addr = addr
				}
			case "dev":
				gw.Interface = fields[i+1]
			}
		}
		if gw.Addr.IsValid() {
			out = append(out, gw)
		}
	}
	return out, sc.Err()
}

// ParseNetstatRoutesBSD reads "netstat -rn" on macOS and the BSDs.
func ParseNetstatRoutesBSD(data []byte) ([]Gateway, error) {
	var out []Gateway
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		if fields[0] != "default" && fields[0] != "0.0.0.0" && fields[0] != "::/0" {
			continue
		}
		addr, err := netip.ParseAddr(stripZone(fields[1]))
		if err != nil {
			continue
		}
		iface := ""
		// The interface column is "Netif"; its position varies between the IPv4
		// and IPv6 tables, so take the last field that looks like a name.
		for i := len(fields) - 1; i >= 2; i-- {
			if isInterfaceName(fields[i]) {
				iface = fields[i]
				break
			}
		}
		out = append(out, Gateway{Addr: addr, Interface: iface})
	}
	return out, sc.Err()
}

// ParseWindowsRoutePrint reads "route print", both the IPv4 and IPv6 tables.
func ParseWindowsRoutePrint(data []byte) ([]Gateway, error) {
	var out []Gateway
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		switch {
		case len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0":
			if addr, err := netip.ParseAddr(fields[2]); err == nil {
				out = append(out, Gateway{Addr: addr})
			}
		case len(fields) >= 4 && fields[2] == "::/0":
			if addr, err := netip.ParseAddr(stripZone(fields[3])); err == nil {
				out = append(out, Gateway{Addr: addr})
			}
		}
	}
	return out, sc.Err()
}

func stripZone(s string) string {
	if i := strings.Index(s, "%"); i >= 0 {
		return s[:i]
	}
	return s
}

func isInterfaceName(s string) bool {
	if s == "" || strings.ContainsAny(s, ".:/") {
		return false
	}
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	// Route flag columns such as "UGScg" are letters too, but they never
	// contain a digit and always appear before the interface column.
	return strings.ContainsAny(s, "0123456789")
}
