package checks

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		portFlag   int
		wantScheme string
		wantHost   string
		wantPort   int
		wantPath   string
		wantURL    string
		wantIsIP   bool
	}{
		{
			name: "bare hostname defaults to https", raw: "example.com",
			wantScheme: "https", wantHost: "example.com", wantPort: 443, wantPath: "/",
			wantURL: "https://example.com/",
		},
		{
			name: "hostname with an unusual port stays tcp", raw: "media.example.com:8096",
			wantScheme: "tcp", wantHost: "media.example.com", wantPort: 8096, wantPath: "/",
			wantURL: "http://media.example.com:8096/",
		},
		{
			name: "port 80 implies http", raw: "example.com:80",
			wantScheme: "http", wantHost: "example.com", wantPort: 80, wantPath: "/",
			wantURL: "http://example.com/",
		},
		{
			name: "port 8443 implies https", raw: "example.com:8443",
			wantScheme: "https", wantHost: "example.com", wantPort: 8443, wantPath: "/",
			wantURL: "https://example.com:8443/",
		},
		{
			name: "explicit url with path", raw: "http://media.example.com:8096/web/index.html",
			wantScheme: "http", wantHost: "media.example.com", wantPort: 8096,
			wantPath: "/web/index.html", wantURL: "http://media.example.com:8096/web/index.html",
		},
		{
			name: "https url without port", raw: "https://example.com/health",
			wantScheme: "https", wantHost: "example.com", wantPort: 443,
			wantPath: "/health", wantURL: "https://example.com/health",
		},
		{
			name: "url query is preserved", raw: "https://example.com/health?deep=1",
			wantScheme: "https", wantHost: "example.com", wantPort: 443,
			wantPath: "/health?deep=1", wantURL: "https://example.com/health?deep=1",
		},
		{
			name: "scheme wins over port derived default", raw: "https://example.com:8096/",
			wantScheme: "https", wantHost: "example.com", wantPort: 8096, wantPath: "/",
			wantURL: "https://example.com:8096/",
		},
		{
			name: "ipv4 literal with port", raw: "192.168.1.10:22",
			wantScheme: "tcp", wantHost: "192.168.1.10", wantPort: 22, wantPath: "/",
			wantURL: "http://192.168.1.10:22/", wantIsIP: true,
		},
		{
			name: "bare ipv6 literal", raw: "2001:db8::1",
			wantScheme: "https", wantHost: "2001:db8::1", wantPort: 443, wantPath: "/",
			wantURL: "https://[2001:db8::1]/", wantIsIP: true,
		},
		{
			name: "bracketed ipv6 with port", raw: "[2001:db8::1]:8443",
			wantScheme: "https", wantHost: "2001:db8::1", wantPort: 8443, wantPath: "/",
			wantURL: "https://[2001:db8::1]:8443/", wantIsIP: true,
		},
		{
			name: "ipv6 url", raw: "http://[2001:db8::1]:8096/x",
			wantScheme: "http", wantHost: "2001:db8::1", wantPort: 8096, wantPath: "/x",
			wantURL: "http://[2001:db8::1]:8096/x", wantIsIP: true,
		},
		{
			name: "port flag overrides everything", raw: "https://example.com:443/", portFlag: 9443,
			wantScheme: "https", wantHost: "example.com", wantPort: 9443, wantPath: "/",
			wantURL: "https://example.com:9443/",
		},
		{
			name: "tcp scheme is explicit", raw: "tcp://db.example.com:5432",
			wantScheme: "tcp", wantHost: "db.example.com", wantPort: 5432, wantPath: "/",
			wantURL: "http://db.example.com:5432/",
		},
		{
			name: "ipv6 address is normalised", raw: "[2001:0db8:0000::0001]:443",
			wantScheme: "https", wantHost: "2001:db8::1", wantPort: 443, wantPath: "/",
			wantURL: "https://[2001:db8::1]/", wantIsIP: true,
		},
		{
			name: "surrounding whitespace is ignored", raw: "  example.com:8096\n",
			wantScheme: "tcp", wantHost: "example.com", wantPort: 8096, wantPath: "/",
			wantURL: "http://example.com:8096/",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTarget(tc.raw, tc.portFlag)
			if err != nil {
				t.Fatalf("ParseTarget(%q) returned error: %v", tc.raw, err)
			}
			if got.Scheme != tc.wantScheme {
				t.Errorf("scheme = %q, want %q", got.Scheme, tc.wantScheme)
			}
			if got.Host != tc.wantHost {
				t.Errorf("host = %q, want %q", got.Host, tc.wantHost)
			}
			if got.Port != tc.wantPort {
				t.Errorf("port = %d, want %d", got.Port, tc.wantPort)
			}
			if got.Path != tc.wantPath {
				t.Errorf("path = %q, want %q", got.Path, tc.wantPath)
			}
			if got.URL() != tc.wantURL {
				t.Errorf("URL() = %q, want %q", got.URL(), tc.wantURL)
			}
			if got.IsIP() != tc.wantIsIP {
				t.Errorf("IsIP() = %v, want %v", got.IsIP(), tc.wantIsIP)
			}
			if got.Raw != tc.raw {
				t.Errorf("Raw = %q, want %q", got.Raw, tc.raw)
			}
		})
	}
}

// An IPv4-mapped literal is an IPv4 address written the long way. Left mapped
// it reports Is6, and the dual-stack step then fails a plain IPv4 target for
// having no IPv6 on this host.
func TestParseTargetUnmapsIPv4MappedLiterals(t *testing.T) {
	got, err := ParseTarget("https://[::ffff:45.83.12.9]:8443", 0)
	if err != nil {
		t.Fatalf("ParseTarget returned error: %v", err)
	}
	if !got.IP.Is4() || got.IP.Is6() {
		t.Errorf("IP = %v (Is4=%v Is6=%v), want a plain IPv4 address", got.IP, got.IP.Is4(), got.IP.Is6())
	}
	if got.Host != "45.83.12.9" {
		t.Errorf("host = %q, want the unmapped address", got.Host)
	}
	if got.HostPort() != "45.83.12.9:8443" {
		t.Errorf("HostPort() = %q", got.HostPort())
	}
}

func TestParseTargetErrors(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		port    int
		wantMsg string
	}{
		{"empty", "", 0, "no target given"},
		{"whitespace only", "   ", 0, "no target given"},
		{"unsupported scheme", "ftp://example.com", 0, "unsupported scheme"},
		{"no host", "https://", 0, "no host"},
		{"non numeric port", "example.com:http", 0, "invalid port"},
		{"port too large", "example.com:70000", 0, "out of range"},
		{"port flag out of range", "example.com", -1, "out of range"},
		{"unbalanced brackets", "[2001:db8::1:443", 0, "cannot parse"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTarget(tc.raw, tc.port)
			if err == nil {
				t.Fatalf("ParseTarget(%q) succeeded, want an error", tc.raw)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("error %q does not contain %q", err, tc.wantMsg)
			}
		})
	}
}

func TestTargetPredicates(t *testing.T) {
	https, _ := ParseTarget("https://example.com", 0)
	if !https.UsesTLS() || !https.UsesHTTP() {
		t.Error("https target should use both TLS and HTTP")
	}
	if https.String() != "https://example.com/" {
		t.Errorf("String() = %q", https.String())
	}
	plain, _ := ParseTarget("http://example.com", 0)
	if plain.UsesTLS() || !plain.UsesHTTP() {
		t.Error("http target should use HTTP but not TLS")
	}
	raw, _ := ParseTarget("example.com:5432", 0)
	if raw.UsesTLS() || raw.UsesHTTP() {
		t.Error("tcp target should use neither HTTP nor TLS")
	}
	if raw.String() != "example.com:5432" {
		t.Errorf("String() = %q, want host:port form", raw.String())
	}
	if raw.HostPort() != "example.com:5432" {
		t.Errorf("HostPort() = %q", raw.HostPort())
	}
	v6, _ := ParseTarget("[2001:db8::1]:5432", 0)
	if v6.HostPort() != "[2001:db8::1]:5432" {
		t.Errorf("HostPort() = %q, want bracketed form", v6.HostPort())
	}
}
