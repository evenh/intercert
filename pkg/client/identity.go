package client

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/evenh/intercert/pkg/identity"
)

const (
	identityKeyFile  = "key.pem"
	identityCertFile = "cert.pem"
	// identityDirMode allows only the owner to read the private key of the machine.
	identityDirMode = 0o700
)

// machineIdentity is the private key of the machine and its identity certificate. The key never
// leaves the machine.
type machineIdentity struct {
	dir  string
	key  crypto.Signer
	id   string
	cert atomic.Pointer[tls.Certificate] // nil until the server approves the machine
}

// loadIdentity reads the identity from dir. If dir has no key, it makes an ECDSA P-384 key.
// A certificate that does not match the key is ignored.
func loadIdentity(dir string) (*machineIdentity, error) {
	if err := os.MkdirAll(dir, identityDirMode); err != nil {
		return nil, fmt.Errorf("make the identity directory: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, identityKeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		keyPEM, err = newIdentityKey(dir)
	}
	if err != nil {
		return nil, fmt.Errorf("read the machine key: %w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("the machine key in %s is not PEM", dir)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the machine key: %w", err)
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("the machine key cannot sign")
	}
	id, err := identity.MachineID(key.Public())
	if err != nil {
		return nil, err
	}
	m := &machineIdentity{dir: dir, key: key, id: id}

	certPEM, err := os.ReadFile(filepath.Join(dir, identityCertFile))
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the identity certificate: %w", err)
	}
	if pair, pairErr := tls.X509KeyPair(certPEM, keyPEM); pairErr == nil {
		m.cert.Store(&pair)
	}
	return m, nil
}

func newIdentityKey(dir string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err = writeFileAtomic(dir, identityKeyFile, keyPEM); err != nil {
		return nil, err
	}
	return keyPEM, nil
}

// setCertificate makes der the identity certificate and writes it to disk. der must be for the
// key of the machine.
func (m *machineIdentity) setCertificate(der []byte) error {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse the identity certificate: %w", err)
	}
	if id, idErr := identity.MachineID(leaf.PublicKey); idErr != nil || id != m.id {
		return errors.New("the identity certificate is not for the key of this machine")
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err = writeFileAtomic(m.dir, identityCertFile, certPEM); err != nil {
		return fmt.Errorf("write the identity certificate: %w", err)
	}
	m.cert.Store(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: m.key, Leaf: leaf})
	return nil
}

// valid reports whether the machine has an identity certificate that has not expired at now.
func (m *machineIdentity) valid(now time.Time) bool {
	c := m.cert.Load()
	return c != nil && now.Before(c.Leaf.NotAfter)
}

// renewAt returns the time at 2/3 of the lifetime of the identity certificate.
func (m *machineIdentity) renewAt() time.Time {
	leaf := m.cert.Load().Leaf
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotBefore.Add(lifetime * 2 / 3) //nolint:mnd // Two thirds of the lifetime.
}

// clientCertificate is the tls.Config.GetClientCertificate function. Each new connection uses
// the current certificate. Without a certificate, the client sends none.
func (m *machineIdentity) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if c := m.cert.Load(); c != nil {
		return c, nil
	}
	return &tls.Certificate{}, nil
}

// writeFileAtomic writes data to dir/name with mode 0600 through a temporary file and a rename.
func writeFileAtomic(dir, name string, data []byte) error {
	file, err := os.CreateTemp(dir, ".intercert-*") // CreateTemp uses mode 0600.
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err = errors.Join(writeErr, file.Close()); err == nil {
		err = os.Rename(file.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(file.Name())
	}
	return err
}
