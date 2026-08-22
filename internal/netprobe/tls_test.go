package netprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipeDialer hands out the client half of an in-memory pipe and runs serve on
// the other half. Nothing touches a socket, so a real TLS handshake can be
// exercised offline.
type pipeDialer struct {
	serve func(net.Conn)
	wg    sync.WaitGroup
}

func (p *pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer server.Close()
		p.serve(server)
	}()
	return client, nil
}

func testServerCert(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating a certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestSystemTLSCompletesAHandshakeWithoutVerifying(t *testing.T) {
	cert := testServerCert(t, "media.example.com")
	dialer := &pipeDialer{serve: func(conn net.Conn) {
		server := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS12,
		})
		_ = server.Handshake()
	}}
	t.Cleanup(dialer.wg.Wait)

	prober := &SystemTLS{Dialer: dialer, Timeout: 5 * time.Second}
	got, err := prober.Probe(context.Background(), "tcp", "media.example.com:443", "media.example.com")
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if got.HandshakeErr != "" {
		t.Fatalf("handshake error = %q", got.HandshakeErr)
	}
	// The certificate is self-signed and would fail verification; the point is
	// that the prober hands it back anyway so the caller can say why.
	if len(got.Chain) != 1 || got.Chain[0].Subject.CommonName != "media.example.com" {
		t.Fatalf("chain = %+v", got.Chain)
	}
	if got.Version < tls.VersionTLS12 || !strings.HasPrefix(got.VersionName, "TLS 1.") {
		t.Errorf("version = %d (%s)", got.Version, got.VersionName)
	}
	if got.ALPN != "h2" {
		t.Errorf("alpn = %q", got.ALPN)
	}
	if got.CipherSuite == "" {
		t.Error("no cipher suite was reported")
	}
}

func TestSystemTLSReportsAPlainHTTPPort(t *testing.T) {
	dialer := &pipeDialer{serve: func(conn net.Conn) {
		// A pipe is synchronous, so the ClientHello has to be drained before
		// anything can be written back, exactly as a real server would.
		var drained sync.WaitGroup
		drained.Add(1)
		go func() {
			defer drained.Done()
			_, _ = io.Copy(io.Discard, conn)
		}()
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		drained.Wait()
	}}
	t.Cleanup(dialer.wg.Wait)

	prober := &SystemTLS{Dialer: dialer, Timeout: 5 * time.Second}
	got, err := prober.Probe(context.Background(), "tcp", "media.example.com:443", "media.example.com")
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	// A failed handshake is a finding, not an error: the caller has to be able
	// to turn it into an explanation.
	if !strings.Contains(got.HandshakeErr, "first record does not look like a TLS handshake") {
		t.Fatalf("handshake error = %q", got.HandshakeErr)
	}
	if len(got.Chain) != 0 {
		t.Errorf("chain = %+v", got.Chain)
	}
}

func TestSystemTLSSurfacesDialErrors(t *testing.T) {
	prober := &SystemTLS{Dialer: dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	})}

	if _, err := prober.Probe(context.Background(), "tcp", "media.example.com:443", "media.example.com"); err == nil {
		t.Fatal("a dial failure must be an error, not a probe result")
	}
}

func TestSystemTLSWithoutDialerIsNotSupported(t *testing.T) {
	prober := &SystemTLS{}
	if _, err := prober.Probe(context.Background(), "tcp", "h:443", "h"); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
}
