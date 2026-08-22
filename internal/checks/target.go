package checks

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Target is the service being diagnosed.
type Target struct {
	// Raw is exactly what the user typed.
	Raw string `json:"raw"`
	// Scheme is "http", "https" or "tcp". "tcp" means no HTTP or TLS checks are
	// applicable.
	Scheme string `json:"scheme"`
	// Host is a hostname or an IP literal, without brackets.
	Host string `json:"host"`
	// Port is the TCP port.
	Port int `json:"port"`
	// Path is the request path used by the HTTP check.
	Path string `json:"path"`
	// IP is set when Host is an IP literal rather than a name.
	IP netip.Addr `json:"-"`

	// portDefaulted and schemeDefaulted record which parts reachdoc chose
	// rather than read out of the target. A preset fills those in and leaves
	// everything the user actually typed alone.
	portDefaulted   bool
	schemeDefaulted bool
}

// IsIP reports whether the target was given as an IP address.
func (t Target) IsIP() bool { return t.IP.IsValid() }

// HostPort returns host:port, bracketing IPv6 literals.
func (t Target) HostPort() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// UsesTLS reports whether TLS checks apply.
func (t Target) UsesTLS() bool { return t.Scheme == "https" }

// UsesHTTP reports whether HTTP checks apply.
func (t Target) UsesHTTP() bool { return t.Scheme == "http" || t.Scheme == "https" }

// URL renders the target as a URL for the HTTP check.
func (t Target) URL() string {
	scheme := t.Scheme
	if scheme == "tcp" {
		scheme = "http"
	}
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (scheme == "http" && t.Port != 80) || (scheme == "https" && t.Port != 443) {
		host = net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

// String renders the target the way the report header shows it.
func (t Target) String() string {
	if t.UsesHTTP() {
		return t.URL()
	}
	return t.HostPort()
}

// ErrNoTarget is returned when no target was given.
var ErrNoTarget = errors.New("no target given")

// DefaultPort is used when the target names neither a port nor a scheme.
const DefaultPort = 443

// ParseTarget accepts the forms a self-hoster actually types:
//
//	example.com                     -> https://example.com:443/
//	example.com:8096                -> tcp   example.com:8096
//	http://example.com:8096/status  -> http://example.com:8096/status
//	192.168.1.10:22                 -> tcp   192.168.1.10:22
//	[2001:db8::1]:443               -> https://[2001:db8::1]:443/
//
// portOverride, when non-zero, wins over any port in the target. A scheme in
// the target always wins over the port-derived default.
func ParseTarget(raw string, portOverride int) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, ErrNoTarget
	}

	t := Target{Raw: raw, Path: "/"}
	schemeGiven := false
	hostPort := s

	if i := strings.Index(s, "://"); i >= 0 {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("cannot parse %q as a URL: %w", raw, err)
		}
		switch u.Scheme {
		case "http", "https", "tcp":
			t.Scheme = u.Scheme
			schemeGiven = true
		default:
			return Target{}, fmt.Errorf("unsupported scheme %q: use http, https or tcp", u.Scheme)
		}
		if u.Host == "" {
			return Target{}, fmt.Errorf("no host in %q", raw)
		}
		hostPort = u.Host
		if p := u.EscapedPath(); p != "" {
			t.Path = p
		}
		if u.RawQuery != "" {
			t.Path += "?" + u.RawQuery
		}
	}

	host, portStr, err := splitHostPort(hostPort)
	if err != nil {
		return Target{}, fmt.Errorf("cannot parse %q: %w", raw, err)
	}
	if host == "" {
		return Target{}, fmt.Errorf("no host in %q", raw)
	}
	t.Host = host

	switch {
	case portOverride != 0:
		t.Port = portOverride
	case portStr != "":
		t.portDefaulted = false
		n, err := strconv.Atoi(portStr)
		if err != nil {
			return Target{}, fmt.Errorf("invalid port %q in %q", portStr, raw)
		}
		t.Port = n
	case t.Scheme == "http":
		t.Port = 80
		t.portDefaulted = true
	case t.Scheme == "https":
		t.Port = 443
		t.portDefaulted = true
	default:
		t.Port = DefaultPort
		t.portDefaulted = true
	}
	if t.Port < 1 || t.Port > 65535 {
		return Target{}, fmt.Errorf("port %d is out of range 1-65535", t.Port)
	}

	if !schemeGiven {
		t.Scheme = schemeForPort(t.Port)
		t.schemeDefaulted = true
	}

	if addr, err := netip.ParseAddr(strings.Trim(t.Host, "[]")); err == nil {
		// ::ffff:45.83.12.9 is an IPv4 address written the long way. Left
		// mapped it reports Is6, and the dual-stack check would then tell the
		// user that their IPv4 address needs IPv6 on this host to be reached.
		t.IP = addr.Unmap()
		t.Host = t.IP.String()
	} else if strings.ContainsAny(t.Host, "[]") {
		return Target{}, fmt.Errorf("cannot parse %q as a host", t.Host)
	}

	return t, nil
}

// ApplyPreset fills in whatever the target did not say from a service preset:
// the port when none was given, and the scheme when none was given and no port
// implied one. What the user typed always wins -- a preset is a default, not an
// override, or "reachdoc --preset jellyfin host:9096" would silently diagnose
// the wrong port.
func ApplyPreset(t Target, preset *Preset) Target {
	if preset == nil || preset.Port() == 0 {
		return t
	}
	// A bare hostname says nothing at all, so the preset supplies both. A
	// scheme without a port already implies its own port -- "https://host"
	// means 443, and a preset must not quietly move it, because that is the
	// reverse proxy in front of the service and a perfectly ordinary thing to
	// diagnose.
	if t.portDefaulted && t.schemeDefaulted {
		t.Port = preset.Port()
		t.Scheme = preset.Scheme
		t.portDefaulted, t.schemeDefaulted = false, false
		return t
	}
	if t.schemeDefaulted && preset.Covers(t.Port) {
		t.Scheme = preset.Scheme
		t.schemeDefaulted = false
	}
	return t
}

// schemeForPort maps the ports where the protocol is unambiguous. Everything
// else stays "tcp": guessing HTTP for, say, port 22 produces confusing output,
// and the user can always be explicit by passing a URL.
func schemeForPort(port int) string {
	switch port {
	case 80, 8080:
		return "http"
	case 443, 8443:
		return "https"
	default:
		return "tcp"
	}
}

func splitHostPort(s string) (host, port string, err error) {
	// A bare IPv6 literal has colons but no port.
	if addr, perr := netip.ParseAddr(s); perr == nil {
		return addr.String(), "", nil
	}
	h, p, serr := net.SplitHostPort(s)
	if serr == nil {
		return h, p, nil
	}
	var addrErr *net.AddrError
	if errors.As(serr, &addrErr) && addrErr.Err == "missing port in address" {
		return strings.Trim(s, "[]"), "", nil
	}
	return "", "", serr
}
