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
	"strconv"
	"strings"
)

// SystemListeners enumerates listening TCP sockets using whatever the host
// offers: /proc/net/tcp on Linux, lsof or netstat on macOS and the BSDs,
// netstat -ano on Windows.
//
// The file reader and the commander are fields so the parsers can be tested
// against captured output from all three platforms.
type SystemListeners struct {
	Cmd      Commander
	ReadFile func(string) ([]byte, error)
	GOOS     string

	source string
}

// NewSystemListeners returns a ListenerLister for the current host.
func NewSystemListeners(cmd Commander) *SystemListeners {
	return &SystemListeners{Cmd: cmd, ReadFile: os.ReadFile, GOOS: runtime.GOOS}
}

func (s *SystemListeners) Source() string {
	if s.source == "" {
		return "unknown"
	}
	return s.source
}

func (s *SystemListeners) Listeners(ctx context.Context) ([]Listener, error) {
	goos := s.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	readFile := s.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}

	if goos == "linux" {
		var all []Listener
		var found bool
		for _, f := range []struct {
			path  string
			proto string
		}{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}} {
			data, err := readFile(f.path)
			if err != nil {
				continue
			}
			found = true
			listeners, err := ParseProcNetTCP(data, f.proto)
			if err != nil {
				return nil, fmt.Errorf("parsing %s: %w", f.path, err)
			}
			all = append(all, listeners...)
		}
		if found {
			s.source = "/proc/net/tcp"
			return all, nil
		}
	}

	type strategy struct {
		name   string
		binary string
		args   []string
		parse  func([]byte) ([]Listener, error)
	}
	var strategies []strategy
	switch goos {
	case "windows":
		strategies = []strategy{{"netstat -ano", "netstat", []string{"-ano", "-p", "TCP"}, ParseNetstatWindows}}
	default:
		strategies = []strategy{
			{"lsof", "lsof", []string{"-nP", "-iTCP", "-sTCP:LISTEN"}, ParseLsof},
			{"netstat -an", "netstat", []string{"-an"}, ParseNetstatBSD},
		}
	}

	if s.Cmd == nil {
		return nil, ErrNotSupported
	}
	var lastErr error
	for _, st := range strategies {
		if _, err := s.Cmd.LookPath(st.binary); err != nil {
			lastErr = err
			continue
		}
		out, err := s.Cmd.Run(ctx, st.binary, st.args...)
		if err != nil && len(bytes.TrimSpace(out)) == 0 {
			lastErr = fmt.Errorf("%s: %w", st.name, err)
			continue
		}
		listeners, err := st.parse(out)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", st.name, err)
			continue
		}
		s.source = st.name
		return listeners, nil
	}
	if lastErr == nil {
		lastErr = ErrNotSupported
	}
	return nil, lastErr
}

// tcpListenState is the value /proc/net/tcp uses for TCP_LISTEN.
const tcpListenState = "0A"

// ParseProcNetTCP reads Linux's /proc/net/tcp or /proc/net/tcp6 and returns the
// sockets in the LISTEN state. Addresses in those files are hex, with each
// 32-bit word in host byte order, which is why the bytes get reversed.
func ParseProcNetTCP(data []byte, proto string) ([]Listener, error) {
	var out []Listener
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "sl") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != tcpListenState {
			continue
		}
		ap, err := parseProcAddrPort(fields[1])
		if err != nil {
			continue
		}
		out = append(out, Listener{Proto: proto, Addr: ap})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseProcAddrPort(field string) (netip.AddrPort, error) {
	host, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q", field)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("malformed port %q: %w", portHex, err)
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q: %w", host, err)
	}
	switch len(raw) {
	case 4:
		reverse(raw)
		addr, _ := netip.AddrFromSlice(raw)
		return netip.AddrPortFrom(addr, uint16(port)), nil
	case 16:
		for i := 0; i < 16; i += 4 {
			reverse(raw[i : i+4])
		}
		addr, _ := netip.AddrFromSlice(raw)
		return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("address %q has an unexpected length", host)
	}
}

func reverse(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

// ParseLsof reads the output of "lsof -nP -iTCP -sTCP:LISTEN".
func ParseLsof(data []byte) ([]Listener, error) {
	var out []Listener
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "COMMAND") || strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.Contains(line, "(LISTEN)") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		// NAME is the second-to-last field, "(LISTEN)" the last.
		name := fields[len(fields)-2]
		proto := "tcp"
		for _, f := range fields {
			if f == "IPv6" {
				proto = "tcp6"
			}
		}
		ap, err := parseHostPortLoose(name)
		if err != nil {
			continue
		}
		pid, _ := strconv.Atoi(fields[1])
		out = append(out, Listener{Proto: proto, Addr: ap, PID: pid, Process: fields[0]})
	}
	return out, sc.Err()
}

// ParseNetstatBSD reads the output of "netstat -an" on macOS and the BSDs,
// where the port is separated from the address by a dot rather than a colon.
func ParseNetstatBSD(data []byte) ([]Listener, error) {
	var out []Listener
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		if !strings.EqualFold(fields[len(fields)-1], "LISTEN") {
			continue
		}
		proto := strings.ToLower(fields[0])
		if !strings.HasPrefix(proto, "tcp") {
			continue
		}
		ap, err := parseBSDAddr(fields[3])
		if err != nil {
			continue
		}
		normalised := "tcp"
		if proto == "tcp6" || (ap.Addr().Is6() && !ap.Addr().Is4In6()) {
			normalised = "tcp6"
		}
		out = append(out, Listener{Proto: normalised, Addr: ap})
	}
	return out, sc.Err()
}

// parseBSDAddr parses "127.0.0.1.8096", "*.22", "::1.8096" and
// "fe80::1%lo0.8096".
func parseBSDAddr(s string) (netip.AddrPort, error) {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q", s)
	}
	host, portStr := s[:i], s[i+1:]
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("malformed port in %q", s)
	}
	return addrPortFromHost(host, uint16(port))
}

// ParseNetstatWindows reads the output of "netstat -ano -p TCP".
func ParseNetstatWindows(data []byte) ([]Listener, error) {
	var out []Listener
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || !strings.EqualFold(fields[0], "TCP") {
			continue
		}
		if !strings.EqualFold(fields[3], "LISTENING") {
			continue
		}
		ap, err := parseHostPortLoose(fields[1])
		if err != nil {
			continue
		}
		pid := 0
		if len(fields) >= 5 {
			pid, _ = strconv.Atoi(fields[4])
		}
		proto := "tcp"
		if ap.Addr().Is6() && !ap.Addr().Is4In6() {
			proto = "tcp6"
		}
		out = append(out, Listener{Proto: proto, Addr: ap, PID: pid})
	}
	return out, sc.Err()
}

// parseHostPortLoose parses "1.2.3.4:80", "[::1]:80", "*:80" and "[::]:80".
func parseHostPortLoose(s string) (netip.AddrPort, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q", s)
	}
	host, portStr := s[:i], s[i+1:]
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("malformed port in %q", s)
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return addrPortFromHost(host, uint16(port))
}

func addrPortFromHost(host string, port uint16) (netip.AddrPort, error) {
	switch host {
	case "*", "":
		// lsof and netstat print a wildcard bind as "*". Whether the socket is
		// v4 or v6 is carried by the protocol column, and either way it accepts
		// connections on every interface, which is all the checks need.
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{}), port), nil
	case "*.*":
		return netip.AddrPort{}, fmt.Errorf("not a local address")
	}
	if idx := strings.Index(host, "%"); idx >= 0 {
		host = host[:idx]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr.Unmap(), port), nil
}
