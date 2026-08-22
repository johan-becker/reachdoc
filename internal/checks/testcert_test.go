package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// The TLS tests issue real certificates at run time rather than embedding
// fixtures. A fixture with a fixed expiry date rots; a certificate generated
// against the test's own fixed clock does not, and the x509 verification being
// exercised is the same code a browser runs.

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

// certSpec describes one certificate to issue.
type certSpec struct {
	commonName  string
	dnsNames    []string
	ipAddresses []net.IP
	notBefore   time.Time
	notAfter    time.Time
	// leaf makes a self-signed certificate an ordinary end-entity certificate:
	// not a CA, and without the certificate-signing key usage. That is the
	// shape Go's generate_cert.go, node-forge/selfsigned and most appliance
	// defaults produce, and it is the one a service generates on first start.
	leaf bool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "reachdoc test root", Organization: []string{"reachdoc tests"}},
		NotBefore:             testTime.Add(-365 * 24 * time.Hour),
		NotAfter:              testTime.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating the CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the CA certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// issue signs a leaf certificate with the CA.
func (ca *testCA) issue(t *testing.T, spec certSpec) *x509.Certificate {
	t.Helper()
	return createCert(t, spec, ca.cert, ca.key)
}

// selfSigned issues a certificate that signs itself, the way a service does
// when it generates one on first start.
func selfSigned(t *testing.T, spec certSpec) *x509.Certificate {
	t.Helper()
	return createCert(t, spec, nil, nil)
}

func createCert(t *testing.T, spec certSpec, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	notBefore, notAfter := spec.notBefore, spec.notAfter
	if notBefore.IsZero() {
		notBefore = testTime.Add(-24 * time.Hour)
	}
	if notAfter.IsZero() {
		notAfter = testTime.Add(60 * 24 * time.Hour)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: spec.commonName},
		DNSNames:              spec.dnsNames,
		IPAddresses:           spec.ipAddresses,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	signer, signerKey := parent, parentKey
	if signer == nil {
		// Self-signed: the template is its own parent.
		if !spec.leaf {
			template.IsCA = true
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		signer, signerKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("creating a certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing a certificate: %v", err)
	}
	return cert
}
