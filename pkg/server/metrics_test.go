package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestHTTPHandler makes sure that /readyz follows the state of the server, and that /metrics
// shows the gRPC calls and the machines in the database.
func TestHTTPHandler(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	if _, err := store.EnrollMachine(t.Context(), db, store.Machine{
		ID: "m1", Hostname: "web1", State: store.MachinePending, PublicKey: []byte{1},
	}); err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(newDBCollector(db, noCertificate, slog.New(slog.DiscardHandler)))
	m := newGRPCMetrics(reg)
	_, _ = m.unary(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: "/x.Service/IssueCert"},
		func(context.Context, any) (any, error) { return nil, status.Error(codes.FailedPrecondition, "pending") })
	var hasCertificate atomic.Bool
	health := &readiness{db: db, hasCertificate: hasCertificate.Load}
	h := newHTTPHandler(reg, health, "")
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		body, _ := io.ReadAll(rec.Body)
		return rec.Code, string(body)
	}

	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Errorf("/healthz = %d", code)
	}
	if code, _ := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("/readyz before the gRPC listener = %d, want 503", code)
	}
	health.serving.Store(true)
	if code, _ := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("/readyz without a server certificate = %d, want 503", code)
	}
	hasCertificate.Store(true)
	if code, body := get("/readyz"); code != http.StatusOK {
		t.Errorf("/readyz = %d %s, want 200", code, body)
	}
	health.draining.Store(true)
	if code, _ := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("/readyz while draining = %d, want 503", code)
	}
	_, body := get("/metrics")
	for _, want := range []string{
		`intercert_grpc_requests_total{code="FailedPrecondition",method="IssueCert"} 1`,
		`intercert_machines{state="pending"} 1`,
		`intercert_machines{state="revoked"} 0`,
		`intercert_policy_names{state="pending"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics has no line %s", want)
		}
	}
}

// TestCertMetrics makes sure that the metrics tell the expiry of each allowed name, the state
// of the certificates, the pauses and the use of the limits, and that no label has a serial.
func TestCertMetrics(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := store.DecideNames(ctx, db, "m1", store.NameAllowed, []string{"a.example.com", "b.example.com", "c.example.com"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certs := map[string]*x509.Certificate{
		"a.example.com": {NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), SerialNumber: big.NewInt(42)},
		"b.example.com": {NotBefore: now.Add(-100 * 24 * time.Hour), NotAfter: now.Add(-time.Hour), SerialNumber: big.NewInt(43)},
	}
	certificate := func(_ context.Context, name string) (*x509.Certificate, error) {
		if c, ok := certs[name]; ok {
			return c, nil
		}
		return nil, fs.ErrNotExist
	}
	if _, err := store.RecordACMEEvent(ctx, db, store.ACMEEvent{DNSName: "c.example.com", Error: "rate limited", Problem: "rateLimited"}); err != nil {
		t.Fatal(err)
	}
	a := certs["a.example.com"]
	renewalStart := a.NotAfter.Add(-time.Duration(float64(a.NotAfter.Sub(a.NotBefore)) * certmagic.DefaultRenewalWindowRatio))
	reg := prometheus.NewRegistry()
	reg.MustRegister(newDBCollector(db, certificate, slog.New(slog.DiscardHandler)))
	h := newHTTPHandler(reg, &readiness{db: db, hasCertificate: func() bool { return true }}, "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		fmt.Sprintf(`intercert_certificate_expiry_timestamp_seconds{name="a.example.com"} %s`, promFloat(certs["a.example.com"].NotAfter.Unix())),
		fmt.Sprintf(`intercert_certificate_start_timestamp_seconds{name="a.example.com"} %s`, promFloat(certs["a.example.com"].NotBefore.Unix())),
		fmt.Sprintf(`intercert_certificate_renewal_timestamp_seconds{name="a.example.com"} %s`, promFloat(renewalStart.Unix())),
		`intercert_certificates{state="valid"} 1`,
		`intercert_certificates{state="expired"} 1`,
		`intercert_certificates{state="missing"} 1`,
		`intercert_acme_paused_names 1`,
		`intercert_acme_pause_until_timestamp_seconds{name="c.example.com"}`,
		`intercert_acme_limit_used_ratio{limit="failed_validations"} 0.2`,
		`intercert_machine_certificates{state="outdated"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics has no line %s", want)
		}
	}
	for _, serial := range []string{"serial", "fingerprint", "sha256"} {
		if strings.Contains(body, serial) {
			t.Errorf("/metrics has %q: a label with a serial number makes many series", serial)
		}
	}
}

// promFloat formats a number like the Prometheus text format: 1.7e+09 for large numbers.
func promFloat(n int64) string {
	return strconv.FormatFloat(float64(n), 'g', -1, 64)
}

// TestMetricsToken makes sure that /metrics requires the bearer token if it is set, and that the
// probes require no token.
func TestMetricsToken(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/token"
	if err := os.WriteFile(path, []byte(" s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := readMetricsToken(path)
	if err != nil || token != "s3cret" {
		t.Fatalf("readMetricsToken = %q, %v, want s3cret", token, err)
	}
	if err = os.WriteFile(path, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = readMetricsToken(path); err == nil {
		t.Error("readMetricsToken accepted an empty file")
	}

	h := newHTTPHandler(newRegistry(), &readiness{}, token)
	for _, tc := range []struct {
		path, auth string
		want       int
	}{
		{path: "/metrics", want: http.StatusUnauthorized},
		{path: "/metrics", auth: "Bearer wrong", want: http.StatusUnauthorized},
		{path: "/metrics", auth: "s3cret", want: http.StatusUnauthorized},
		{path: "/metrics", auth: "Bearer s3cret", want: http.StatusOK},
		{path: "/healthz", want: http.StatusOK},
		{path: "/readyz", want: http.StatusServiceUnavailable}, // Not ready, but no 401.
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("GET %s with %q = %d, want %d", tc.path, tc.auth, rec.Code, tc.want)
		}
	}
}
