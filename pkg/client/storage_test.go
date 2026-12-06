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
	"path/filepath"
	"slices"
	"testing"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func TestCertificateNeedsRefreshBeforeExpiry(t *testing.T) {
	t.Parallel()
	storage := newTestStorage(t, t.TempDir())
	const domain = "example.com"
	now := time.Now()
	if !storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("missing certificate must be fetched")
	}
	pair := testCertificate(t, now, now.Add(48*time.Hour))
	if err := storage.Store(domain, pair); err != nil {
		t.Fatal(err)
	}
	if storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("the client replaced a valid certificate")
	}
	if !storage.certificateNeedsRefresh(domain, now.Add(25*time.Hour)) {
		t.Fatal("certificate close to expiry must be refreshed")
	}
}

func TestCertificateReconciliationRejectsIncompletePairs(t *testing.T) {
	t.Parallel()
	storage := newTestStorage(t, t.TempDir())
	now := time.Now()
	const domain = "example.com"
	pair := testCertificate(t, now, now.Add(48*time.Hour))
	if err := storage.Store(domain, pair); err != nil {
		t.Fatal(err)
	}
	if domains, err := storage.LocallyStoredDomains(); err != nil || !slices.Equal(domains, []string{domain}) {
		t.Fatalf("stored domains = %v, err = %v", domains, err)
	}
	_, keyFile, err := storage.paths(domain)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if !storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("a certificate without its private key must be fetched again")
	}
	other := testCertificate(t, now, now.Add(48*time.Hour))
	if err = os.WriteFile(keyFile, []byte(other.GetPrivateKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	if !storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("a certificate with a mismatched private key must be fetched again")
	}
	if domains, listErr := storage.LocallyStoredDomains(); listErr != nil || len(domains) != 0 {
		t.Fatalf("stored domains = %v, err = %v", domains, listErr)
	}
}

// TestStoreWildcardCertificate makes sure that a wildcard certificate gets a file name that is
// valid on Windows, and that the client finds it again.
func TestStoreWildcardCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	storage := newTestStorage(t, dir)
	now := time.Now()
	const domain = "*.example.com"
	if err := storage.Store(domain, testCertificate(t, now, now.Add(48*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wildcard_.example.com.cer")); err != nil {
		t.Fatalf("the wildcard certificate file: %v", err)
	}
	if domains, err := storage.LocallyStoredDomains(); err != nil || !slices.Equal(domains, []string{domain}) {
		t.Fatalf("stored domains = %v, err = %v, want [%s]", domains, err, domain)
	}
	if storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("the client does not find the wildcard certificate")
	}
	if _, _, err := storage.paths("a.*.example.com"); err == nil {
		t.Fatal("paths accepted a \"*\" that is not the first label")
	}
}

func TestStoreKeepsInstalledCertificateOnFailure(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	storage := newTestStorage(t, directory)
	now := time.Now()
	const domain = "example.com"
	original := testCertificate(t, now, now.Add(48*time.Hour))
	if err := storage.Store(domain, original); err != nil {
		t.Fatal(err)
	}
	replacement := testCertificate(t, now, now.Add(72*time.Hour))
	if err := storage.Store(
		domain,
		&api.IssueCertResponse{Certificate: replacement.GetCertificate(), PrivateKey: original.GetPrivateKey()},
	); err == nil {
		t.Fatal("stored an invalid pair")
	}
	if storage.certificateNeedsRefresh(domain, now) {
		t.Fatal("invalid response damaged the installed pair")
	}
	certFile, keyFile, err := storage.paths(domain)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(keyFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = storage.Store(domain, replacement); err == nil {
		t.Fatal("expected a private-key publish failure")
	}
	contents, err := os.ReadFile(certFile)
	if err != nil || string(contents) != original.GetCertificate() {
		t.Fatalf("original certificate was not restored: %v", err)
	}
	if leftovers, globErr := filepath.Glob(
		filepath.Join(directory, ".intercert-*"),
	); globErr != nil ||
		len(leftovers) != 0 {
		t.Fatalf("temporary files = %v, err = %v", leftovers, globErr)
	}
}

func newTestStorage(t *testing.T, directory string) *CertStorage {
	t.Helper()
	storage, err := NewCertStorage(directory, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return storage
}

func testCertificate(t *testing.T, now, expires time.Time) *api.IssueCertResponse {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"example.com", "*.example.com"},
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
