package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

// tlsEnv wires a probe result carrying the given chain, verified against ca.
func tlsEnv(t *testing.T, ca *testCA, chain ...*x509.Certificate) *Env {
	t.Helper()
	env := testEnv(t, "https://media.example.com")
	if ca != nil {
		env.TLSRoots = ca.pool
	} else {
		env.TLSRoots = x509.NewCertPool()
	}
	env.TLS = &fake.TLS{Result: &netprobe.TLSResult{
		Version:     tls.VersionTLS13,
		VersionName: "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256",
		ALPN:        "h2",
		Chain:       chain,
	}}
	return env
}

func TestTLSValidCertificatePasses(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{commonName: "media.example.com", dnsNames: []string{"media.example.com"}})
	env := tlsEnv(t, ca, leaf, ca.cert)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "media.example.com", "tls 1.3")
	if got.Facts["days_until_expiry"] != 59 && got.Facts["days_until_expiry"] != 60 {
		t.Errorf("days_until_expiry = %v", got.Facts["days_until_expiry"])
	}
	if got.Facts["alpn"] != "h2" {
		t.Errorf("facts = %v", got.Facts)
	}
	// The prober must be asked for SNI with the target name.
	if calls := env.TLS.(*fake.TLS).Calls; len(calls) != 1 || calls[0] != "tcp media.example.com:443 media.example.com" {
		t.Errorf("prober calls = %v", calls)
	}
}

func TestTLSExpiredCertificateFails(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{
		commonName: "media.example.com",
		dnsNames:   []string{"media.example.com"},
		notBefore:  testTime.Add(-90 * 24 * time.Hour),
		notAfter:   testTime.Add(-5 * 24 * time.Hour),
	})
	env := tlsEnv(t, ca, leaf, ca.cert)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "expired 5 day(s) ago", "certbot renew", "certbot.timer", "reload")
	if got.Facts["days_until_expiry"].(int) >= 0 {
		t.Errorf("days_until_expiry = %v", got.Facts["days_until_expiry"])
	}
}

func TestTLSExpiringSoonWarns(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{
		commonName: "media.example.com",
		dnsNames:   []string{"media.example.com"},
		notAfter:   testTime.Add(9 * 24 * time.Hour),
	})
	env := tlsEnv(t, ca, leaf, ca.cert)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "expires in 9 day(s)", "http-01", "port 80")
}

// The threshold is a spec-named constant, so both sides of it are pinned:
// under 21 days warns, 21 days and more passes.
func TestTLSExpiryWarningBoundary(t *testing.T) {
	tests := []struct {
		name string
		left time.Duration
		want Status
	}{
		{"20 days", 20 * 24 * time.Hour, StatusWarn},
		{"just under 21 days", 21*24*time.Hour - time.Hour, StatusWarn},
		{"exactly 21 days", 21 * 24 * time.Hour, StatusPass},
		{"21 days and 23 hours", 21*24*time.Hour + 23*time.Hour, StatusPass},
		{"22 days", 22 * 24 * time.Hour, StatusPass},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t)
			leaf := ca.issue(t, certSpec{
				commonName: "media.example.com",
				dnsNames:   []string{"media.example.com"},
				notAfter:   testTime.Add(tc.left),
			})
			env := tlsEnv(t, ca, leaf, ca.cert)

			wantStatus(t, runTLS(context.Background(), env), tc.want)
		})
	}
}

func TestTLSNotYetValidCertificateFails(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{
		commonName: "media.example.com",
		dnsNames:   []string{"media.example.com"},
		notBefore:  testTime.Add(48 * time.Hour),
		notAfter:   testTime.Add(90 * 24 * time.Hour),
	})
	env := tlsEnv(t, ca, leaf, ca.cert)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "not valid until", "clock", "timedatectl")
}

func TestTLSWrongHostCertificateFails(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{commonName: "other.example.org", dnsNames: []string{"other.example.org", "www.other.example.org"}})
	env := tlsEnv(t, ca, leaf, ca.cert)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "not valid for media.example.com", "other.example.org", "subject alternative names", "reverse proxy")
	if got.Err == "" {
		t.Error("the verification error must be carried through")
	}
}

func TestTLSSelfSignedCertificateFails(t *testing.T) {
	// Both shapes of self-signed certificate have to be recognised: the one
	// that marks itself a CA, and the ordinary end-entity certificate a
	// service generates on first start, which does not.
	for _, tc := range []struct {
		name string
		leaf bool
	}{
		{"self-signed CA", false},
		{"self-signed end-entity certificate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := selfSigned(t, certSpec{
				commonName: "media.example.com",
				dnsNames:   []string{"media.example.com"},
				leaf:       tc.leaf,
			})
			env := tlsEnv(t, nil, leaf)

			got := runTLS(context.Background(), env)

			wantStatus(t, got, StatusFail)
			wantMentions(t, got, "self-signed", "certbot", "dns-01", "caddy")
			// The wrong diagnosis here is "the intermediate is missing", whose
			// fix -- serve fullchain.pem -- cannot work for a certificate that
			// has no issuer above it.
			for _, d := range append(append([]string{got.Summary}, got.Detail...), got.Fix...) {
				if strings.Contains(d, "fullchain") {
					t.Errorf("result suggests serving a full chain: %q", d)
				}
			}
		})
	}
}

// Every remediation that names the target has to survive an IP literal: no
// public authority issues a certificate for an address, so "certbot -d
// 192.168.1.25" is a command that cannot work.
func TestTLSIPTargetIsNeverToldToRunCertbotForAnAddress(t *testing.T) {
	cases := map[string]func(t *testing.T) *Env{
		"self-signed": func(t *testing.T) *Env {
			leaf := selfSigned(t, certSpec{commonName: "jellyfin", ipAddresses: []net.IP{net.ParseIP("192.168.1.25")}, leaf: true})
			return tlsEnv(t, nil, leaf)
		},
		"untrusted issuer": func(t *testing.T) *Env {
			ca := newTestCA(t)
			leaf := ca.issue(t, certSpec{commonName: "jellyfin", ipAddresses: []net.IP{net.ParseIP("192.168.1.25")}})
			return tlsEnv(t, newTestCA(t), leaf, ca.cert)
		},
		"wrong name": func(t *testing.T) *Env {
			ca := newTestCA(t)
			leaf := ca.issue(t, certSpec{commonName: "media", dnsNames: []string{"media.example.com"}})
			return tlsEnv(t, ca, leaf, ca.cert)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			env := build(t)
			env.Target, _ = ParseTarget("https://192.168.1.25:8443", 0)

			got := runTLS(context.Background(), env)

			wantStatus(t, got, StatusFail)
			for _, fix := range got.Fix {
				if strings.Contains(fix, "-d 192.168.1.25") {
					t.Errorf("fix asks a public CA for a certificate for an address: %q", fix)
				}
			}
			wantMentions(t, got, "dns name")
		})
	}
}

func TestTLSMissingIntermediateFails(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{commonName: "media.example.com", dnsNames: []string{"media.example.com"}})
	// The server sends only the leaf, which is the classic "works in one
	// browser, fails in another" configuration.
	env := tlsEnv(t, nil, leaf)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "only its own certificate", "fullchain.pem", "ssl_certificate")
}

func TestTLSUntrustedIssuerFails(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	leaf := ca.issue(t, certSpec{commonName: "media.example.com", dnsNames: []string{"media.example.com"}})
	// A complete chain, but rooted in a CA the client does not have.
	env := tlsEnv(t, other, leaf, ca.cert)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "not signed by an authority", "let's encrypt", "private ca")
}

func TestTLSPlainHTTPPortFails(t *testing.T) {
	env := tlsEnv(t, nil)
	env.TLS = &fake.TLS{Result: &netprobe.TLSResult{
		HandshakeErr: "tls: first record does not look like a TLS handshake",
	}}

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "plain http", "http://media.example.com:443", "reverse proxy")
	if got.Facts["handshake_error"] == "" {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestTLSOldProtocolVersionFails(t *testing.T) {
	env := tlsEnv(t, nil)
	env.TLS = &fake.TLS{Result: &netprobe.TLSResult{
		HandshakeErr: "remote error: tls: protocol version not supported",
	}}

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "tls version", "tls 1.2")
}

func TestTLSNegotiatedOldVersionWarns(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{commonName: "media.example.com", dnsNames: []string{"media.example.com"}})
	env := tlsEnv(t, ca, leaf, ca.cert)
	env.TLS = &fake.TLS{Result: &netprobe.TLSResult{
		Version:     tls.VersionTLS10,
		VersionName: "TLS 1.0",
		CipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA",
		Chain:       []*x509.Certificate{leaf, ca.cert},
	}}

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "tls 1.0", "refuse anything below tls 1.2")
}

func TestTLSIPTargetUsesNoSNIAndChecksIPSANs(t *testing.T) {
	ca := newTestCA(t)
	leaf := ca.issue(t, certSpec{commonName: "media", ipAddresses: []net.IP{net.ParseIP("45.83.12.9")}})
	env := tlsEnv(t, ca, leaf, ca.cert)
	env.Target, _ = ParseTarget("https://45.83.12.9", 0)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusPass)
	if calls := env.TLS.(*fake.TLS).Calls; len(calls) != 1 || calls[0] != "tcp 45.83.12.9:443 " {
		t.Errorf("prober calls = %v, want an empty SNI for an IP target", calls)
	}
}

func TestTLSNoCertificatePresentedFails(t *testing.T) {
	env := tlsEnv(t, nil)

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "no certificate")
}

func TestTLSSkippedForNonTLSTargets(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	wantStatus(t, runTLS(context.Background(), env), StatusSkip)
}

func TestTLSDialFailureFails(t *testing.T) {
	env := tlsEnv(t, nil)
	env.TLS = &fake.TLS{Err: errors.New("connection refused")}

	got := runTLS(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "could not be opened")
}

func TestTLSWithoutProberWarns(t *testing.T) {
	env := testEnv(t, "https://media.example.com")
	wantStatus(t, runTLS(context.Background(), env), StatusWarn)
}

func TestCertNamesFallsBackToTheCommonName(t *testing.T) {
	leaf := selfSigned(t, certSpec{commonName: "legacy.example.com"})
	names := certNames(leaf)
	if len(names) != 1 || names[0] != "legacy.example.com (common name only, which modern clients ignore)" {
		t.Errorf("certNames = %v", names)
	}
}
