package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
)

func TestLoadOrCreateCAKeepsTheCA(t *testing.T) {
	t.Parallel()
	storage := &certmagic.FileStorage{Path: t.TempDir()}
	first, err := LoadOrCreateCA(t.Context(), storage)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateCA(t.Context(), storage)
	if err != nil {
		t.Fatal(err)
	}
	if !first.cert.Equal(second.cert) {
		t.Fatal("a second start made a new identity CA")
	}
	if alg := first.cert.SignatureAlgorithm; alg != x509.ECDSAWithSHA384 {
		t.Errorf("signature algorithm = %v, want ECDSAWithSHA384", alg)
	}
}

func TestLoadCAFromFiles(t *testing.T) {
	t.Parallel()
	certPEM, keyPEM, err := newCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if err = os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadCA(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadCA(certFile, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("LoadCA accepted a missing key file")
	}
}

func TestSignMakesAClientCertificate(t *testing.T) {
	t.Parallel()
	ca, err := LoadOrCreateCA(t.Context(), &certmagic.FileStorage{Path: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.Sign(key.Public(), "web1.example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cert.Verify(x509.VerifyOptions{
		Roots:     ca.Pool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatalf("the machine certificate does not verify as a client certificate: %v", err)
	}
	id, err := MachineID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "intercert:machine:"+id {
		t.Errorf("URIs = %v, want intercert:machine:%s", cert.URIs, id)
	}
	if cert.Subject.CommonName != "web1.example.com" {
		t.Errorf("CommonName = %q", cert.Subject.CommonName)
	}
}

func TestMachineIDIsStable(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := MachineID(key.Public())
	b, _ := MachineID(&key.PublicKey)
	c, _ := MachineID(other.Public())
	if a != b || a == c || len(a) != 64 {
		t.Fatalf("MachineID: same key %q and %q, other key %q", a, b, c)
	}
}

func TestTLSConfigIsCNSA(t *testing.T) {
	t.Parallel()
	c := TLSConfig()
	if c.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %x, want TLS 1.3", c.MinVersion)
	}
	for _, curve := range c.CurvePreferences {
		if curve != tls.CurveP384 && curve != tls.SecP384r1MLKEM1024 {
			t.Errorf("CurvePreferences has %v, want only P-384 groups", curve)
		}
	}
}
