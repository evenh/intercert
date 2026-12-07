// Package identity holds the machine identity: the identity CA, machine IDs and the TLS settings
// that the server and the client share.
package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"time"

	"github.com/caddyserver/certmagic"
)

const (
	// caLifetime is the lifetime of a generated identity CA.
	caLifetime = 10 * 365 * 24 * time.Hour
	// clockSkew moves NotBefore back, so that a machine with a slow clock accepts a new certificate.
	clockSkew = 5 * time.Minute
	// serialBits is the size of a random certificate serial number.
	serialBits = 128

	caCertStorageKey = "intercert/identity-ca/ca.crt"
	caKeyStorageKey  = "intercert/identity-ca/ca.key"
	caLockName       = "intercert_identity_ca"
)

// The server and the client send keepalive pings on the gRPC connection. Without traffic, a
// load balancer can close the renewal stream after its idle timeout. The pings also show a
// connection that is broken.
const (
	// KeepaliveInterval is the time without traffic before a side sends a ping. It is less than
	// the idle timeout of most load balancers.
	KeepaliveInterval = time.Minute
	// KeepaliveTimeout is the time to wait for the answer to a ping. Then the connection closes.
	KeepaliveTimeout = 20 * time.Second
)

// TLSConfig returns the TLS settings that the server and the client share. They follow CNSA 1.0:
// TLS 1.3 only, and key exchange with P-384. The hybrid SecP384r1MLKEM1024 adds post-quantum
// protection. Go does not let a program select TLS 1.3 cipher suites.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},
	}
}

// MachineID returns the ID of the machine that holds the private key of pub: the hex SHA-256 of
// the DER-encoded public key (SPKI). The same key always gives the same ID.
func MachineID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("encode the public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// CA is the identity CA. It signs the client certificates of machines.
type CA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// LoadCA reads the identity CA from PEM files, for example a CA that cert-manager manages.
func LoadCA(certFile, keyFile string) (*CA, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read the identity CA certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read the identity CA key: %w", err)
	}
	return parseCA(certPEM, keyPEM)
}

// LoadOrCreateCA reads the identity CA from storage. If storage has no CA, it makes a new
// ECDSA P-384 CA and stores it. A storage lock makes sure that replicas make only one CA.
func LoadOrCreateCA(ctx context.Context, storage certmagic.Storage) (*CA, error) {
	if err := storage.Lock(ctx, caLockName); err != nil {
		return nil, fmt.Errorf("lock the identity CA: %w", err)
	}
	defer func() { _ = storage.Unlock(context.WithoutCancel(ctx), caLockName) }()

	certPEM, err := storage.Load(ctx, caCertStorageKey)
	if err == nil {
		var keyPEM []byte
		if keyPEM, err = storage.Load(ctx, caKeyStorageKey); err != nil {
			return nil, fmt.Errorf("load the identity CA key: %w", err)
		}
		return parseCA(certPEM, keyPEM)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("load the identity CA: %w", err)
	}

	certPEM, keyPEM, err := newCA()
	if err != nil {
		return nil, err
	}
	// Store the key first. A certificate without its key must not exist.
	if err = storage.Store(ctx, caKeyStorageKey, keyPEM); err != nil {
		return nil, fmt.Errorf("store the identity CA key: %w", err)
	}
	if err = storage.Store(ctx, caCertStorageKey, certPEM); err != nil {
		return nil, fmt.Errorf("store the identity CA certificate: %w", err)
	}
	return parseCA(certPEM, keyPEM)
}

// newCA makes a self-signed ECDSA P-384 CA and returns it as PEM.
// ponytail: no CA rotation. The CA lives 10 years. Add a second trusted CA if rotation is necessary.
func newCA() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("make the identity CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "intercert identity CA"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, fmt.Errorf("make the identity CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode the identity CA key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func parseCA(certPEM, keyPEM []byte) (*CA, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse the identity CA: %w", err)
	}
	if !pair.Leaf.IsCA {
		return nil, errors.New("the identity CA certificate is not a CA certificate")
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("the identity CA key cannot sign")
	}
	return &CA{cert: pair.Leaf, key: key}, nil
}

// Pool returns a certificate pool that contains only the CA certificate.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// Sign returns a DER-encoded client certificate for the machine with the public key pub.
// The certificate has CommonName hostname and the URI SAN intercert:machine:<id>.
func (ca *CA) Sign(pub crypto.PublicKey, hostname string, lifetime time.Duration) ([]byte, error) {
	id, err := MachineID(pub)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		URIs:         []*url.URL{{Scheme: "intercert", Opaque: "machine:" + id}},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, pub, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign the certificate of machine %s: %w", id, err)
	}
	return der, nil
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return nil, fmt.Errorf("make a serial number: %w", err)
	}
	return serial, nil
}
