package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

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
	reg.MustRegister(newDBCollector(db, slog.New(slog.DiscardHandler)))
	m := newGRPCMetrics(reg)
	_, _ = m.unary(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: "/x.Service/IssueCert"},
		func(context.Context, any) (any, error) { return nil, status.Error(codes.FailedPrecondition, "pending") })
	var hasCertificate atomic.Bool
	health := &readiness{db: db, hasCertificate: hasCertificate.Load}
	h := newHTTPHandler(reg, health)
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
