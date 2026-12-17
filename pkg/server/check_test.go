package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// TestCheckCertificate makes sure that the check compares the certificate of a host with the
// certificate of intercert.
func TestCheckCertificate(t *testing.T) {
	t.Parallel()
	host := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(host.Close)
	u, err := url.Parse(host.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.ParseUint(u.Port(), 10, 32)
	otherPEM, _ := newServerCertPEM(t, 2)
	block, _ := pem.Decode(otherPEM)
	other, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	closed, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint32(closed.Addr().(*net.TCPAddr).Port)
	_ = closed.Close()

	// The httptest certificate has the IP address 127.0.0.1. validDNSName accepts the address,
	// so the test connects to it without DNS.
	const name = "127.0.0.1"
	stored := map[string]*x509.Certificate{name: host.Certificate()}
	s := NewAdminService(nil, func(_ context.Context, n string) (*x509.Certificate, error) {
		if c, ok := stored[n]; ok {
			return c, nil
		}
		return nil, fs.ErrNotExist
	}, nil, nil, slog.New(slog.DiscardHandler))
	viewer := withPrincipal(t.Context(), roleViewer)

	res, err := s.CheckCertificate(viewer, &api.CheckCertificateRequest{DnsName: name, Port: uint32(port)})
	if err != nil || !res.GetMatch() || res.GetError() != "" || res.GetPresented().GetSerial() == "" {
		t.Fatalf("check of the same certificate = %v, %v, want a match", res, err)
	}

	// A host with another certificate does not match.
	stored[name] = other
	res, err = s.CheckCertificate(viewer, &api.CheckCertificateRequest{DnsName: name, Port: uint32(port)})
	if err != nil || res.GetMatch() || res.GetPresented().GetSha256() == res.GetExpected().GetSha256() {
		t.Errorf("check of another certificate = %v, %v, want no match", res, err)
	}

	// If the host is not available, the result has an error and the certificate of intercert.
	res, err = s.CheckCertificate(viewer, &api.CheckCertificateRequest{DnsName: name, Port: closedPort})
	if err != nil || !strings.HasPrefix(res.GetError(), "cannot connect to ") || res.GetPresented() != nil ||
		res.GetExpected() == nil {
		t.Errorf("check of a closed port = %v, %v, want an error in the result", res, err)
	}

	tests := []struct {
		name string
		ctx  context.Context
		req  *api.CheckCertificateRequest
		code codes.Code
	}{
		{"no role", withPrincipal(t.Context(), roleNone), &api.CheckCertificateRequest{DnsName: name},
			codes.PermissionDenied},
		{"no certificate", viewer, &api.CheckCertificateRequest{DnsName: "a.example.com"}, codes.NotFound},
		{"wildcard", viewer, &api.CheckCertificateRequest{DnsName: "*.example.com"}, codes.InvalidArgument},
		{"port", viewer, &api.CheckCertificateRequest{DnsName: name, Port: 70000}, codes.InvalidArgument},
	}
	for _, tt := range tests {
		if _, err = s.CheckCertificate(tt.ctx, tt.req); status.Code(err) != tt.code {
			t.Errorf("%s: CheckCertificate = %v, want %v", tt.name, err, tt.code)
		}
	}
}

// TestStoredCertificate makes sure that the lookup finds only the certificate of the exact name
// in the storage of CertMagic.
func TestStoredCertificate(t *testing.T) {
	t.Parallel()
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil },
	})
	t.Cleanup(cache.Stop)
	magic = certmagic.New(cache, certmagic.Config{Storage: &certmagic.FileStorage{Path: t.TempDir()}})
	magic.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{CA: "https://ca.test/dir"})}
	s := &IssuerService{magic: magic}
	storeManagedCertificate(t, magic, "*.example.com", 7, time.Now().Add(time.Hour))

	if c, err := s.storedCertificate(t.Context(), "*.example.com"); err != nil || c.SerialNumber.Int64() != 7 {
		t.Errorf("storedCertificate(*.example.com) = %v, want the wildcard certificate", err)
	}
	if _, err := s.storedCertificate(t.Context(), "web.example.com"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("storedCertificate(web.example.com) = %v, want fs.ErrNotExist", err)
	}
	if _, err := s.storedCertificate(t.Context(), "web.example.org"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("storedCertificate(web.example.org) = %v, want fs.ErrNotExist", err)
	}
}
