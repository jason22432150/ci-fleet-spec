package agentidentity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

var errFixtureTLS = errors.New("fixture controller trust unavailable")

const fixtureControllerName = "controller.fixture.invalid"

// fixtureAuthority is an ephemeral, in-memory test CA, never a production
// issuer. No certificate or private key is written to disk.
type fixtureAuthority struct {
	root *x509.Certificate
	key ed25519.PrivateKey
}

func fixtureSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil || n.Sign() == 0 {
		return nil, errFixtureTLS
	}
	return n, nil
}

func newFixtureAuthority(now time.Time) (*fixtureAuthority, error) {
	if now.IsZero() {
		return nil, errFixtureTLS
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errFixtureTLS
	}
	serial, err := fixtureSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: "CI Fleet disposable fixture CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return nil, errFixtureTLS
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errFixtureTLS
	}
	return &fixtureAuthority{root: root, key: key}, nil
}

// serverTLS issues a separate server-only leaf and returns its SPKI
// SHA-256 pin, not the root fingerprint. The invitation must carry this
// pin through an independently trusted enrollment channel.
func (a *fixtureAuthority) serverTLS(now time.Time) (*tls.Config, [32]byte, error) {
	var empty [32]byte
	if a == nil || a.root == nil || len(a.key) != ed25519.PrivateKeySize ||
		now.Before(a.root.NotBefore) || !now.Before(a.root.NotAfter) {
		return nil, empty, errFixtureTLS
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, empty, errFixtureTLS
	}
	serial, err := fixtureSerial()
	if err != nil {
		return nil, empty, err
	}
	notAfter := now.Add(10*time.Minute)
	if notAfter.After(a.root.NotAfter) {
		notAfter = a.root.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: fixtureControllerName},
		DNSNames: []string{fixtureControllerName},
		NotBefore: now, NotAfter: notAfter,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.root, pub, a.key)
	if err != nil {
		return nil, empty, errFixtureTLS
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, empty, errFixtureTLS
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
	}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo), nil
}

// fixtureClientTLS requires BOTH ordinary certificate chain/hostname/time
// verification and an independently expected server-leaf SPKI pin. No
// InsecureSkipVerify, ambient root pool, client credentials or resumption.
func fixtureClientTLS(rootDER []byte, pin [32]byte) (*tls.Config, error) {
	if pin == ([32]byte{}) || len(rootDER) == 0 || len(rootDER) > 16384 {
		return nil, errFixtureTLS
	}
	root, err := x509.ParseCertificate(append([]byte(nil), rootDER...))
	if err != nil || !root.IsCA || !root.BasicConstraintsValid ||
		root.PublicKeyAlgorithm != x509.Ed25519 || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		root.CheckSignatureFrom(root) != nil {
		return nil, errFixtureTLS
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs: roots,
		ServerName: fixtureControllerName,
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 ||
				len(state.PeerCertificates) == 0 {
				return errFixtureTLS
			}
			leaf := state.PeerCertificates[0]
			if leaf.IsCA || leaf.PublicKeyAlgorithm != x509.Ed25519 ||
				sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != pin {
				return errFixtureTLS
			}
			return nil
		},
	}, nil
}
