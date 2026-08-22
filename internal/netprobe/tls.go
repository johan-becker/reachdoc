package netprobe

import (
	"context"
	"crypto/tls"
	"time"
)

// SystemTLS performs a TLS handshake without verifying the peer.
//
// Verification is deliberately left to the caller. reachdoc has to explain why
// a certificate would be rejected -- expired, issued for another name, signed
// by nobody the client trusts -- and a handshake that aborts at the first
// problem never reveals the rest. So the handshake is completed with
// verification off and the certificate chain is examined afterwards.
type SystemTLS struct {
	Dialer  Dialer
	Timeout time.Duration
}

// NewSystemTLS returns a TLSProber that connects with d.
func NewSystemTLS(d Dialer, timeout time.Duration) *SystemTLS {
	return &SystemTLS{Dialer: d, Timeout: timeout}
}

func (s *SystemTLS) Probe(ctx context.Context, network, address, serverName string) (*TLSResult, error) {
	if s.Dialer == nil {
		return nil, ErrNotSupported
	}
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}

	conn, err := s.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	client := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // reachdoc verifies separately, on purpose
		NextProtos:         []string{"h2", "http/1.1"},
		// Old versions are offered so that a server stuck on TLS 1.0 is
		// diagnosed rather than merely failing to connect.
		MinVersion: tls.VersionTLS10,
	})

	result := &TLSResult{}
	if err := client.HandshakeContext(ctx); err != nil {
		result.HandshakeErr = err.Error()
		return result, nil
	}
	state := client.ConnectionState()
	result.Version = state.Version
	result.VersionName = tls.VersionName(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	result.ALPN = state.NegotiatedProtocol
	result.Chain = state.PeerCertificates
	return result, nil
}
