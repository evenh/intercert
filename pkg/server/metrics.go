package server

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

const (
	// readyTimeout limits the database check of /readyz.
	readyTimeout = 2 * time.Second
	// collectTimeout limits the database queries of a scrape.
	collectTimeout = 5 * time.Second
	// httpShutdownTimeout limits the shutdown of the HTTP listener.
	httpShutdownTimeout = 5 * time.Second
	// readHeaderTimeout limits the time of a client to send the request headers.
	readHeaderTimeout = 10 * time.Second
	// httpIdleTimeout closes a keep-alive connection that sends no request for this time.
	httpIdleTimeout = 2 * time.Minute
	// methodKey is the name of the label and the log field for the gRPC method.
	methodKey = "method"
)

// grpcMetrics counts the gRPC calls and measures their duration.
type grpcMetrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func newGRPCMetrics(reg prometheus.Registerer) *grpcMetrics {
	m := &grpcMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "intercert_grpc_requests_total",
			Help: "gRPC calls by method and status code. For IssueCert, PermissionDenied is a denied name and FailedPrecondition a pending name.",
		}, []string{methodKey, logCode}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "intercert_grpc_request_duration_seconds",
			Help:    "Duration of the unary gRPC calls.",
			Buckets: []float64{.01, .05, .25, 1, 5, 30, 120, 600},
		}, []string{methodKey}),
	}
	reg.MustRegister(m.requests, m.duration)
	return m
}

func (m *grpcMetrics) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	start := time.Now()
	res, err := handler(ctx, req)
	method := path.Base(info.FullMethod)
	m.duration.WithLabelValues(method).Observe(time.Since(start).Seconds())
	m.requests.WithLabelValues(method, status.Code(err).String()).Inc()
	return res, err
}

func (m *grpcMetrics) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	err := handler(srv, ss)
	m.requests.WithLabelValues(path.Base(info.FullMethod), status.Code(err).String()).Inc()
	return err
}

// readiness decides the answer of /readyz.
type readiness struct {
	db             *sql.DB
	hasCertificate func() bool // Tells if the server certificate is available.
	serving        atomic.Bool // The gRPC listener accepts calls.
	draining       atomic.Bool // The server stops soon.
}

func (r *readiness) ready(ctx context.Context) error {
	switch {
	case r.draining.Load():
		return errors.New("the server stops")
	case !r.serving.Load():
		return errors.New("the gRPC listener does not accept calls yet")
	case !r.hasCertificate():
		return errors.New("the server has no valid certificate now")
	}
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	if err := r.db.PingContext(ctx); err != nil {
		return errors.New("the database is not available")
	}
	return nil
}

// newHTTPHandler returns the handler of the HTTP listener: /healthz and /readyz.
func newHTTPHandler(r *readiness) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, req *http.Request) {
		if err := r.ready(req.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// newMetricsHandler returns the handler of the metrics listener: /metrics only.
func newMetricsHandler(reg *prometheus.Registry) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

// newRegistry returns a registry with the Go runtime and process metrics.
func newRegistry() *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return reg
}

// serveHTTP serves h on ln until ctx is canceled. It returns after the shutdown, which takes at
// most httpShutdownTimeout.
func serveHTTP(ctx context.Context, ln net.Listener, h http.Handler, logger *slog.Logger) {
	s := &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout, IdleTimeout: httpIdleTimeout}
	shutdown := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(shutdown)
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), httpShutdownTimeout)
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
	})
	if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.ErrorContext(ctx, "the HTTP listener stopped", "error", err)
	}
	if !stop() { // The shutdown started, so Serve returned because of it. Wait for it to end.
		<-shutdown
	}
}
