package checks

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// certExpiryWarnDays is when a certificate stops being comfortably valid. Under
// three weeks there is still time to fix a broken renewal, which is exactly
// when somebody should be told. A certificate with a full 21 days left is still
// comfortable, so the warning starts below it.
const certExpiryWarnDays = 21

// TLSCertificate connects, completes a handshake without verifying anything,
// and then examines the certificate chain itself so that it can say which of
// the several possible problems is the actual one.
func TLSCertificate() Check {
	return New("tls", "TLS certificate", runTLS)
}

func runTLS(ctx context.Context, env *Env) Result {
	if !env.Target.UsesTLS() {
		return skip(fmt.Sprintf("The target is %s, so there is no TLS to check.", env.Target.Scheme))
	}
	if env.TLS == nil {
		return warn("No TLS prober was configured, so the certificate could not be examined.")
	}

	serverName := env.Target.Host
	if env.Target.IsIP() {
		// SNI carries names, not addresses; sending one is a protocol error.
		serverName = ""
	}

	cctx, cancel := context.WithTimeout(ctx, env.timeout())
	defer cancel()
	probe, err := env.TLS.Probe(cctx, "tcp", env.Target.HostPort(), serverName)
	if err != nil {
		return fail(fmt.Sprintf("The TLS connection to %s could not be opened.", env.Target.HostPort())).
			withDetail("The port did not accept a connection at all, so nothing about the certificate can be said yet.").
			withErr(err)
	}
	if probe == nil {
		return warn("The TLS prober returned nothing.")
	}

	res := Result{Facts: map[string]any{"server_name": serverName}}
	if proxy := env.State.Proxy; proxy != "" {
		// The reverse-proxy step has already established that this name
		// resolves into somebody else's ranges. Whatever the handshake finds
		// below belongs to them, and reading it as a verdict on this host's
		// own certificate is the mistake worth heading off.
		res.Facts["proxied_by"] = proxy
		res = res.withDetail(fmt.Sprintf("This certificate is %s's, not this host's: the name resolves into their ranges. The origin's own certificate is not tested by this step and does not have to be publicly trusted.", proxy))
	}
	if probe.HandshakeErr != "" {
		return handshakeFailure(res, env, probe)
	}

	res.Facts["version"] = probe.VersionName
	res.Facts["cipher_suite"] = probe.CipherSuite
	if probe.ALPN != "" {
		res.Facts["alpn"] = probe.ALPN
	}
	if len(probe.Chain) == 0 {
		return res.withStatus(StatusFail, "The handshake succeeded but the server presented no certificate.").
			withDetail("That is not a working HTTPS server; something is answering on the port that is not the service you think it is.")
	}

	leaf := probe.Chain[0]
	now := env.now()
	res.Facts["subject"] = leaf.Subject.CommonName
	res.Facts["issuer"] = leaf.Issuer.CommonName
	res.Facts["not_before"] = leaf.NotBefore.UTC().Format(time.RFC3339)
	res.Facts["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
	res.Facts["san"] = certNames(leaf)
	res.Facts["chain_length"] = len(probe.Chain)
	daysLeft := int(leaf.NotAfter.Sub(now).Hours() / 24)
	res.Facts["days_until_expiry"] = daysLeft

	res = res.withDetail(
		fmt.Sprintf("Presented by %s, issued by %s", quoteName(leaf.Subject.CommonName), quoteName(leaf.Issuer.CommonName)),
		fmt.Sprintf("Valid from %s to %s", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339)),
		"Names on the certificate: "+joinStrings(certNames(leaf)),
		fmt.Sprintf("Negotiated %s with %s%s", probe.VersionName, probe.CipherSuite, alpnSuffix(probe.ALPN)),
	)

	if now.After(leaf.NotAfter) {
		return res.withStatus(StatusFail, fmt.Sprintf("The certificate expired %s ago, on %s.", humanDuration(now.Sub(leaf.NotAfter)), leaf.NotAfter.UTC().Format("2 January 2006"))).
			withDetail("Every browser refuses an expired certificate with a full-page warning, so from a visitor's point of view the site is down.").
			withFix(
				"Renew it. With certbot: sudo certbot renew --force-renewal, then reload the service that serves it.",
				"Then find out why the automatic renewal stopped: systemctl status certbot.timer, or check the renewal cron job. A renewal that needs port 80 fails silently if the port forward was removed.",
				"Reloading matters as much as renewing: most servers keep the old certificate in memory until they are told to re-read it.",
			)
	}
	if now.Before(leaf.NotBefore) {
		return res.withStatus(StatusFail, fmt.Sprintf("The certificate is not valid until %s.", leaf.NotBefore.UTC().Format("2 January 2006 15:04 MST"))).
			withDetail("Either the certificate was issued for the future, or this machine's clock is wrong. A clock that is wrong here is usually wrong for everything else too.").
			withFix(
				"Check the clock: timedatectl on Linux, or `date -u`. Enable NTP if it is off.",
				"If the clock is right, reissue the certificate.",
			)
	}

	if err := leaf.VerifyHostname(hostForVerification(env)); err != nil {
		res := res.withStatus(StatusFail, fmt.Sprintf("The certificate is not valid for %s.", env.Target.Host)).
			withDetail(
				"It is a real certificate, but it was issued for a different name, so browsers reject it before they look at anything else.",
				"Names on the certificate: "+joinStrings(certNames(leaf)),
				"Requested name: "+env.Target.Host).
			withErr(err)
		if env.Target.IsIP() {
			return res.withFix(
				fmt.Sprintf("The target is an address, so the certificate would need %s in its IP subject alternative names. No public authority issues those.", env.Target.Host),
				"Point a DNS name at this address, then obtain the certificate for that name and connect to it by name.",
				"Inside a LAN, a certificate from your own CA with this address in its IP SANs works, provided every client trusts that CA.",
			)
		}
		return res.withFix(
			fmt.Sprintf("Reissue the certificate with %s in its subject alternative names.", env.Target.Host),
			"If several names share the host, list them all: certbot -d example.com -d www.example.com -d media.example.com",
			"If a reverse proxy sits in front, check that it selects the right certificate for this name; a mismatched default virtual host serves the wrong one.",
		)
	}

	if verifyErr := verifyChain(leaf, probe.Chain, env, now); verifyErr != nil {
		return untrustedChain(res, env, leaf, probe.Chain, verifyErr)
	}

	if daysLeft < certExpiryWarnDays {
		return res.withStatus(StatusWarn, fmt.Sprintf("The certificate is valid but expires in %d day(s), on %s.", daysLeft, leaf.NotAfter.UTC().Format("2 January 2006"))).
			withDetail("Nothing is broken yet. If renewal is automatic this is normal; if it is not, this is the last comfortable moment to fix it.").
			withFix(
				"Confirm that renewal is armed: systemctl list-timers | grep certbot, or check the renewal cron job.",
				"A renewal that uses the HTTP-01 challenge needs inbound port 80 to keep working; if the forward was removed, renewal will fail quietly.",
			)
	}

	if probe.Version != 0 && probe.Version < tlsVersion12 {
		return res.withStatus(StatusWarn, fmt.Sprintf("The certificate is fine, but the connection negotiated %s.", probe.VersionName)).
			withDetail("Current browsers refuse anything below TLS 1.2, so the certificate being valid does not help them.").
			withFix("Enable TLS 1.2 and 1.3 in the server's configuration and disable everything older.")
	}

	return res.withStatus(StatusPass, fmt.Sprintf("The certificate is valid for %s and expires in %d day(s).", env.Target.Host, daysLeft))
}

// tlsVersion12 is crypto/tls's TLS 1.2 constant, repeated here so the checks
// package does not need to import crypto/tls for one number.
const tlsVersion12 uint16 = 0x0303

// handshakeFailure turns a failed handshake into the specific cause where the
// error text allows it. These three cover nearly every real case.
func handshakeFailure(res Result, env *Env, probe *netprobe.TLSResult) Result {
	res.Facts["handshake_error"] = probe.HandshakeErr
	text := strings.ToLower(probe.HandshakeErr)
	res = res.withDetail("Handshake error: " + probe.HandshakeErr)

	switch {
	case strings.Contains(text, "first record does not look like a tls handshake"),
		strings.Contains(text, "server gave http response to https client"):
		return res.withStatus(StatusFail, fmt.Sprintf("Port %d speaks plain HTTP, not HTTPS.", env.Target.Port)).
			withDetail("The server answered, but with something that is not TLS. Requesting https:// from a plain HTTP port fails exactly like this.").
			withFix(
				fmt.Sprintf("Use http://%s instead, or configure TLS on this port.", env.Target.HostPort()),
				"If a reverse proxy terminates TLS, point reachdoc at the proxy's port rather than at the backend's.",
			)
	case strings.Contains(text, "protocol version"), strings.Contains(text, "unsupported version"):
		return res.withStatus(StatusFail, "The server and a current client cannot agree on a TLS version.").
			withDetail("The server offers only versions that modern clients have removed, so every up-to-date browser refuses to connect.").
			withFix("Enable TLS 1.2 and TLS 1.3 in the server's configuration.")
	case strings.Contains(text, "no application protocol"), strings.Contains(text, "alpn"):
		return res.withStatus(StatusFail, "The server rejected the connection during ALPN negotiation.").
			withFix("Allow http/1.1 as well as h2 in the server's ALPN configuration.")
	}
	return res.withStatus(StatusFail, "The TLS handshake failed.").
		withFix(
			"Check the server's TLS configuration and its error log; the handshake error above is usually quoted there verbatim.",
		)
}

// untrustedChain distinguishes the three reasons a chain fails to verify,
// because they have three different fixes.
func untrustedChain(res Result, env *Env, leaf *x509.Certificate, chain []*x509.Certificate, verifyErr error) Result {
	res = res.withErr(verifyErr)
	switch {
	case isSelfSigned(leaf):
		res = res.withStatus(StatusFail, "The certificate is self-signed, so no browser will trust it.").
			withDetail(
				"A self-signed certificate encrypts the connection but proves nothing, and every client shows a full-page warning before letting anyone past it.",
				"This is what a service ships with by default, and what a reverse proxy serves when it has no certificate configured for this name.")
		return res.withFix(publicCertificateFix(env)...)
	case len(chain) == 1:
		return res.withStatus(StatusFail, "The server sent only its own certificate and not the issuing intermediate, so the chain cannot be verified.").
			withDetail(
				"Some clients paper over this by fetching the missing intermediate themselves; many do not. The result is a site that works in one browser and fails in another, which is why this is so often misdiagnosed.",
				"The certificate itself is fine: it is the chain that is incomplete.").
			withFix(
				"Serve the full chain. With certbot the file to point at is fullchain.pem, not cert.pem.",
				"nginx: ssl_certificate must be the fullchain file. Apache: SSLCertificateChainFile, or a fullchain in SSLCertificateFile.",
			)
	default:
		res = res.withStatus(StatusFail, "The certificate is not signed by an authority that clients trust.").
			withDetail(
				"The chain is complete but ends somewhere no browser recognises: a private CA, an expired root, or an intermediate that does not belong to this leaf.",
				"Verification error: "+verifyErr.Error())
		return res.withFix(publicCertificateFix(env)...).
			withFix("If a private CA is deliberate, every client has to be given that CA explicitly; that is a fine choice inside a LAN and never works on the public internet.")
	}
}

// publicCertificateFix is how to get a certificate clients trust. For an IP
// literal that is not "run certbot -d <address>": no public authority issues
// certificates for IP addresses, so the advice has to be a name first.
func publicCertificateFix(env *Env) []string {
	if env.Target.IsIP() {
		return []string{
			fmt.Sprintf("No public authority issues certificates for an address, so nothing can make %s trusted as it stands.", env.Target.Host),
			fmt.Sprintf("Point a DNS name at %s, obtain a certificate for that name (certbot, Caddy or Traefik will), and connect to the service by name.", env.Target.Host),
			"If this stays inside a LAN, issue the certificate from your own CA with the address in its IP subject alternative names and install that CA on every client.",
		}
	}
	return []string{
		fmt.Sprintf("Get a certificate from a publicly trusted authority, for example Let's Encrypt. With certbot: sudo certbot certonly --standalone -d %s (that needs inbound port 80 to work).", env.Target.Host),
		"If port 80 cannot be opened, use the DNS-01 challenge instead: it proves ownership through a TXT record and needs no inbound connection at all.",
		"Caddy and Traefik obtain and renew certificates on their own; putting either in front is often less work than maintaining certbot.",
	}
}

func verifyChain(leaf *x509.Certificate, chain []*x509.Certificate, env *Env, now time.Time) error {
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         env.TLSRoots,
		Intermediates: intermediates,
		CurrentTime:   now,
		// The hostname is checked separately so that a name mismatch and an
		// untrusted issuer produce different messages.
		DNSName: "",
	})
	return err
}

// isSelfSigned reports whether a certificate signed itself.
//
// It deliberately does not use CheckSignatureFrom, which first requires the
// signer to be a CA -- BasicConstraintsValid with IsCA, plus KeyUsageCertSign.
// A self-signed *server* certificate is not a CA and does not have that key
// usage, which is exactly the shape Go's generate_cert.go, node-forge and most
// appliance defaults produce, so CheckSignatureFrom rejects the very
// certificates this function exists to recognise. Checking the signature
// directly skips that gate.
func isSelfSigned(cert *x509.Certificate) bool {
	if cert.Subject.String() != cert.Issuer.String() {
		return false
	}
	if len(cert.AuthorityKeyId) > 0 && len(cert.SubjectKeyId) > 0 &&
		!bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// hostForVerification is the name the certificate has to cover. For an IP
// target that is the address, which x509 checks against the IP SANs.
func hostForVerification(env *Env) string {
	return strings.Trim(env.Target.Host, "[]")
}

func certNames(cert *x509.Certificate) []string {
	names := append([]string(nil), cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		names = append(names, ip.String())
	}
	for _, uri := range cert.URIs {
		names = append(names, uri.String())
	}
	if len(names) == 0 && cert.Subject.CommonName != "" {
		names = append(names, cert.Subject.CommonName+" (common name only, which modern clients ignore)")
	}
	return names
}

func quoteName(name string) string {
	if name == "" {
		return "(no common name)"
	}
	return name
}

func alpnSuffix(alpn string) string {
	if alpn == "" {
		return ""
	}
	return ", ALPN " + alpn
}

func humanDuration(d time.Duration) string {
	days := int(d.Hours() / 24)
	switch {
	case days >= 1:
		return fmt.Sprintf("%d day(s)", days)
	case d.Hours() >= 1:
		return fmt.Sprintf("%d hour(s)", int(d.Hours()))
	default:
		return fmt.Sprintf("%d minute(s)", int(d.Minutes()))
	}
}
