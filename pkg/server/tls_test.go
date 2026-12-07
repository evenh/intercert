package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// newServerCertPEM returns a self-signed P-384 server certificate for 127.0.0.1, as PEM.
func newServerCertPEM(t *testing.T, serial int64) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "intercert test server"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestMutualTLS(t *testing.T) {
	t.Parallel()
	ca := testCA(t)
	approved, approvedID := newMachineCert(t, ca)
	revoked, revokedID := newMachineCert(t, ca)
	foreign, _ := newMachineCert(t, testCA(t)) // signed by a different CA

	certPEM, keyPEM := newServerCertPEM(t, 1)
	serverCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)

	fake := &fakeMachines{machines: map[string]store.Machine{
		approvedID: {ID: approvedID, State: store.MachineApproved},
		revokedID:  {ID: revokedID, State: store.MachineRevoked},
	}}
	logger := slog.New(slog.DiscardHandler)
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serverCert, nil }
	s := newGRPCServer(
		serverTLSConfig(getCert, ca),
		newGRPCMetrics(prometheus.NewRegistry()),
		newAuditLog(logger),
		newAuthenticator(fake.seen, logger),
		&IssuerService{renewals: &renewalSubscriptions{}, logger: logger},
		&EnrollmentService{logger: logger},
		&AdminService{logger: logger},
	)

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, s, ln, time.Second) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	tests := []struct {
		name       string
		certs      []tls.Certificate
		maxVersion uint16
		want       codes.Code
	}{
		{"approved machine", []tls.Certificate{approved}, 0, codes.OK},
		{"no client certificate", nil, 0, codes.Unauthenticated},
		{"revoked machine", []tls.Certificate{revoked}, 0, codes.PermissionDenied},
		{"certificate from another CA", []tls.Certificate{foreign}, 0, codes.Unavailable},
		{"TLS 1.2", []tls.Certificate{approved}, tls.VersionTLS12, codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := identity.TLSConfig()
			c.RootCAs, c.Certificates, c.MaxVersion = roots, tt.certs, tt.maxVersion
			if tt.maxVersion != 0 {
				c.MinVersion = tt.maxVersion
			}
			conn, dialErr := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(c)))
			if dialErr != nil {
				t.Fatal(dialErr)
			}
			defer conn.Close()
			callCtx, callCancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer callCancel()
			_, callErr := api.NewCertificateIssuerServiceClient(conn).Ping(callCtx, &api.PingRequest{})
			if got := status.Code(callErr); got != tt.want {
				t.Fatalf("Ping error = %v, want code %v", callErr, tt.want)
			}
		})
	}

	t.Run("health without client certificate", func(t *testing.T) {
		t.Parallel()
		c := identity.TLSConfig()
		c.RootCAs = roots
		conn, dialErr := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(c)))
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer conn.Close()
		res, checkErr := healthpb.NewHealthClient(conn).Check(t.Context(), &healthpb.HealthCheckRequest{})
		if checkErr != nil || res.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Fatalf("Check = %v, %v, want SERVING", res, checkErr)
		}
	})
}

func TestFileCertificateReload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	write := func(certPEM, keyPEM []byte) {
		t.Helper()
		if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(newServerCertPEM(t, 1))
	f, err := newFileCertificate(certFile, keyFile, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	serial := func() int64 { return f.current().Leaf.SerialNumber.Int64() }

	if changed, reloadErr := f.reload(); reloadErr != nil || changed {
		t.Fatalf("reload of the same files = %v, %v, want false, nil", changed, reloadErr)
	}
	write(newServerCertPEM(t, 2))
	if changed, reloadErr := f.reload(); reloadErr != nil || !changed || serial() != 2 {
		t.Fatalf("reload of a new pair = %v, %v, serial %d, want true, nil, 2", changed, reloadErr, serial())
	}
	newCert, _ := newServerCertPEM(t, 3)
	_, oldKey := newServerCertPEM(t, 4)
	write(newCert, oldKey) // A certificate with the wrong key, for example in the middle of an update.
	if _, err = f.reload(); err == nil || serial() != 2 {
		t.Fatalf("reload of a broken pair = %v, serial %d, want an error and serial 2", err, serial())
	}
}
