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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// newServerCertPEM returns a self-signed P-384 server certificate for 127.0.0.1, as PEM.
func newServerCertPEM(t *testing.T, serial int64) ([]byte, []byte) {
	t.Helper()
	return newServerCertPEMUntil(t, serial, time.Now().Add(time.Hour))
}

// newServerCertPEMUntil returns a certificate that is valid until notAfter, and its key.
func newServerCertPEMUntil(t *testing.T, serial int64, notAfter time.Time) ([]byte, []byte) {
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
		NotAfter:     notAfter,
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

	fake := &fakeMachines{machines: map[string]store.Machine{
		approvedID: {ID: approvedID, State: store.MachineApproved},
		revokedID:  {ID: revokedID, State: store.MachineRevoked},
	}}
	addr, roots := startMTLSServer(t, ca, fake)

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
			conn, dialErr := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(c)))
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
		conn, dialErr := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(c)))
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

// pingServer answers Ping without a database.
type pingServer struct {
	api.UnimplementedCertificateIssuerServiceServer
}

func (pingServer) Ping(context.Context, *api.PingRequest) (*api.PingResponse, error) {
	return &api.PingResponse{}, nil
}

// startMTLSServer starts a gRPC server with mTLS and the PROXY listener on a local port. It
// returns the address and the roots for the server certificate.
func startMTLSServer(t *testing.T, ca *identity.CA, fake *fakeMachines) (string, *x509.CertPool) {
	t.Helper()
	certPEM, keyPEM := newServerCertPEM(t, 1)
	serverCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)

	logger := slog.New(slog.DiscardHandler)
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serverCert, nil }
	s := newGRPCServer(
		serverTLSConfig(getCert, ca),
		newGRPCMetrics(prometheus.NewRegistry()),
		newAuditLog(logger),
		newAuthenticator(fake.seen, logger),
		pingServer{},
		&EnrollmentService{logger: logger},
		&AdminService{logger: logger},
		logger,
	)

	var lc net.ListenConfig
	inner, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := proxyListener{Listener: inner, trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}} // As in Run.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, s, ln, time.Second) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	return ln.Addr().String(), roots
}

// TestMutualTLSProxyHeader makes sure that the address in a PROXY header is the address of the
// machine.
func TestMutualTLSProxyHeader(t *testing.T) {
	t.Parallel()
	ca := testCA(t)
	approved, approvedID := newMachineCert(t, ca)
	fake := &fakeMachines{machines: map[string]store.Machine{
		approvedID: {ID: approvedID, State: store.MachineApproved},
	}}
	addr, roots := startMTLSServer(t, ca, fake)
	c := identity.TLSConfig()
	c.RootCAs, c.Certificates = roots, []tls.Certificate{approved}
	header := proxyHeader(proxyCmdProxy, proxyTCP4, []byte{192, 0, 2, 7, 127, 0, 0, 1, 0x12, 0x67, 0x18, 0x9c})
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_, err = conn.Write(header)
		}
		return conn, err
	}
	conn, err := grpc.NewClient(addr, grpc.WithContextDialer(dial), grpc.WithTransportCredentials(credentials.NewTLS(c)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = api.NewCertificateIssuerServiceClient(conn).Ping(t.Context(), &api.PingRequest{}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.lastIP != "192.0.2.7" {
		t.Errorf("the address of the machine is %q, want 192.0.2.7 from the header", fake.lastIP)
	}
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
	write(newServerCertPEMUntil(t, 5, time.Now().Add(-time.Second)))
	if _, err = f.reload(); err == nil || !strings.Contains(err.Error(), "expired") || serial() != 2 {
		t.Fatalf("reload of an expired pair = %v, serial %d, want an expired error and serial 2", err, serial())
	}
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(f.collector())
	families, err := reg.Gather()
	if err != nil || len(families) != 1 || families[0].GetMetric()[0].GetGauge().GetValue() != float64(f.current().Leaf.NotAfter.Unix()) {
		t.Errorf("the expiry metric = %v, %v, want the end of validity of the current certificate", families, err)
	}
}

func TestFileCertificateReadiness(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := &config.ServerConfig{
		TLSCertFile: filepath.Join(dir, "tls.crt"),
		TLSKeyFile:  filepath.Join(dir, "tls.key"),
	}
	synctest.Test(t, func(t *testing.T) {
		write := func(certPEM, keyPEM []byte) {
			t.Helper()
			if err := os.WriteFile(cfg.TLSCertFile, certPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.TLSKeyFile, keyPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(newServerCertPEMUntil(t, 1, time.Now().Add(time.Second)))
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		defer func() {
			cancel()
			wg.Wait()
		}()
		_, ready, err := serverCertificate(ctx, &wg, prometheus.NewRegistry(), cfg, nil, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if !ready() {
			t.Fatal("the current certificate must give readiness")
		}

		time.Sleep(time.Second)
		if ready() {
			t.Fatal("the expired certificate must stop readiness")
		}

		write(newServerCertPEM(t, 2))
		time.Sleep(certFileReloadInterval)
		synctest.Wait()
		if !ready() {
			t.Fatal("the replacement certificate must restore readiness")
		}
	})
}

func TestCertificateNotYetValid(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cert := &tls.Certificate{Leaf: &x509.Certificate{
		NotBefore: now.Add(time.Second),
		NotAfter:  now.Add(time.Minute),
	}}
	if certificateValidAt(cert, now) {
		t.Fatal("a certificate must be invalid before NotBefore")
	}
	if !certificateValidAt(cert, cert.Leaf.NotBefore) {
		t.Fatal("a certificate must be valid at NotBefore")
	}
}

func TestManagedCertificateReadiness(t *testing.T) {
	t.Parallel()
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil },
	})
	defer cache.Stop()
	magic = certmagic.New(cache, certmagic.Config{})
	now := time.Now().Truncate(time.Second)
	const name = "127.0.0.1"
	add := func(serial int64, expires time.Time) {
		t.Helper()
		certPEM, keyPEM := newServerCertPEMUntil(t, serial, expires)
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = magic.CacheUnmanagedTLSCertificate(t.Context(), cert, nil); err != nil {
			t.Fatal(err)
		}
	}
	expires := now.Add(time.Minute)
	add(1, expires)
	if !hasValidCertificate(cache, name, now) {
		t.Fatal("a valid cached certificate must give readiness")
	}
	if hasValidCertificate(cache, name, expires) {
		t.Fatal("an expired cached certificate must stop readiness")
	}
	add(2, expires.Add(time.Hour))
	if !hasValidCertificate(cache, name, expires) {
		t.Fatal("a valid replacement in the cache must restore readiness")
	}
}
