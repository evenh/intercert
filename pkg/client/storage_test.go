package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"testing"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func TestCertificateNeedsRefreshBeforeExpiry(t *testing.T) {
	storage := NewCertStorage(t.TempDir(), slog.New(slog.DiscardHandler))
	const domain = "example.com"
	now := time.Now()
	if !storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("missing certificate must be fetched")
	}
	pair := testCertificate(t, domain, now, now.Add(48*time.Hour))
	path, _ := storage.absoluteFileName(domain, certificate)
	if err := os.WriteFile(path, []byte(pair.Certificate), 0600); err != nil {
		t.Fatal(err)
	}
	if storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("valid certificate should be kept")
	}
	if !storage.certificateNeedsRefresh(domain, now.Add(25*time.Hour)) {
		t.Fatal("certificate close to expiry must be refreshed")
	}
}

func testCertificate(t *testing.T, domain string, now, expires time.Time) *api.IssueCertResponse {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{domain},
		NotBefore: now.Add(-time.Hour), NotAfter: expires,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &api.IssueCertResponse{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey})),
	}
}
