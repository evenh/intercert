package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

func TestCertificateMaintenanceReloadsRenewedCertificate(t *testing.T) {
	t.Setenv("DO_AUTH_TOKEN", "unused")
	issuer, err := NewIssuerService(&config.ServerConfig{
		DNSProvider: "digitalocean", ExpiryCheckAt: time.Hour,
	}, nil, &certmagic.FileStorage{Path: t.TempDir()}, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.cache.Stop)
	issuer.magic.DisableARI = true

	const name = "example.com"
	storeManagedCertificate(t, issuer.magic, name, 1, time.Now().Add(time.Hour))
	if _, err = issuer.magic.CacheManagedCertificate(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	storeManagedCertificate(t, issuer.magic, name, 2, time.Now().Add(30*24*time.Hour))

	if err = issuer.cache.RenewManagedCertificates(t.Context()); err != nil {
		t.Fatal(err)
	}
	cached := issuer.cache.AllMatchingCertificates(name)
	if len(cached) != 1 || cached[0].Leaf.SerialNumber.Int64() != 2 {
		t.Fatalf("cache did not reload the certificate from storage: %v", cached)
	}
}

func TestIssuerConfiguration(t *testing.T) {
	t.Setenv("DO_AUTH_TOKEN", "unused")
	issuer, err := NewIssuerService(&config.ServerConfig{
		DNSProvider: "digitalocean", DNSPropagationDelay: time.Minute,
	}, nil, &certmagic.FileStorage{Path: t.TempDir()}, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.cache.Stop)

	acmeIssuer := issuer.magic.Issuers[0].(*certmagic.ACMEIssuer)
	solver := acmeIssuer.DNS01Solver.(*certmagic.DNS01Solver)
	if solver.TTL != time.Minute || solver.PropagationDelay != time.Minute {
		t.Fatalf("DNS challenge TTL = %s and delay = %s, want %s", solver.TTL, solver.PropagationDelay, time.Minute)
	}
	if s := acmeIssuer.PreferredChains.Smallest; s == nil || !*s {
		t.Fatal("PreferredChains.Smallest is not true")
	}
	if want := (certmagic.StandardKeyGenerator{KeyType: certmagic.P384}); issuer.magic.KeySource != want {
		t.Fatalf("KeySource = %v, want %v", issuer.magic.KeySource, want)
	}
}

func TestDNSSolverResolver(t *testing.T) {
	t.Parallel()
	s := newDNSSolver(&config.ServerConfig{}, nil, nil)
	if len(s.Resolvers) != 0 || s.PropagationTimeout != 0 {
		t.Fatalf("without DNSResolver: Resolvers = %v, timeout = %s, want the CertMagic defaults", s.Resolvers, s.PropagationTimeout)
	}
	s = newDNSSolver(&config.ServerConfig{DNSResolver: "127.0.0.1:5353"}, nil, nil)
	if !slices.Equal(s.Resolvers, []string{"127.0.0.1:5353"}) || s.PropagationTimeout != dnsResolverTimeout {
		t.Fatalf("with DNSResolver: Resolvers = %v, timeout = %s", s.Resolvers, s.PropagationTimeout)
	}
}

func storeManagedCertificate(t *testing.T, cfg *certmagic.Config, name string, serial int64, expires time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: []string{name},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: expires,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey := cfg.Issuers[0].IssuerKey()
	for path, contents := range map[string][]byte{
		certmagic.StorageKeys.SiteCert(issuerKey, name):       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}),
		certmagic.StorageKeys.SitePrivateKey(issuerKey, name): pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey}),
		certmagic.StorageKeys.SiteMeta(issuerKey, name):       []byte(`{}`),
	} {
		if err = cfg.Storage.Store(t.Context(), path, contents); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPEMEncodingRoundTrip(t *testing.T) {
	t.Parallel()
	for name, newKey := range map[string]func() (crypto.Signer, error){
		"ecdsa":   func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
		"ed25519": func() (crypto.Signer, error) { _, k, err := ed25519.GenerateKey(rand.Reader); return k, err },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, err := newKey()
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			keyPEM, err := pemEncodeKey(key)
			if err != nil {
				t.Fatal(err)
			}
			certPEM := pemEncodeCerts(tls.Certificate{Certificate: [][]byte{der, der}})
			if _, err = tls.X509KeyPair([]byte(certPEM), keyPEM); err != nil {
				t.Fatalf("client cannot load the encoded pair: %v", err)
			}
		})
	}
}

// TestMarkSeenEndsTheStream makes sure that a machine that an administrator revoked or deleted
// does not stay online through an open renewal stream.
func TestMarkSeenEndsTheStream(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	s := &IssuerService{db: db, logger: slog.New(slog.DiscardHandler)}
	if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMachineState(ctx, db, "m1", store.MachineApproved); err != nil {
		t.Fatal(err)
	}
	if err := s.markSeen(ctx, "m1"); err != nil {
		t.Fatalf("markSeen(approved) = %v, want no error", err)
	}
	if err := store.SetMachineState(ctx, db, "m1", store.MachineRevoked); err != nil {
		t.Fatal(err)
	}
	if got := status.Code(s.markSeen(ctx, "m1")); got != codes.PermissionDenied {
		t.Errorf("markSeen(revoked) code = %v, want PermissionDenied", got)
	}
	if got := status.Code(s.markSeen(ctx, "none")); got != codes.PermissionDenied {
		t.Errorf("markSeen(deleted) code = %v, want PermissionDenied", got)
	}
}
