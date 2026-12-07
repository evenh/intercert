package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	// metricsShutdownTimeout limits the shutdown of the metrics listener.
	metricsShutdownTimeout = 5 * time.Second
	// metricsReadHeaderTimeout limits the time of a scraper to send the request headers.
	metricsReadHeaderTimeout = 10 * time.Second
)

// metrics are the Prometheus metrics of the client.
type metrics struct {
	expiry      *prometheus.GaugeVec
	requests    *prometheus.CounterVec
	hooks       *prometheus.CounterVec
	stream      prometheus.Gauge
	lastSuccess prometheus.Gauge
}

func newMetrics(reg prometheus.Registerer) *metrics {
	m := &metrics{
		expiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "intercert_client_certificate_expiry_timestamp_seconds",
			Help: "End of validity of the certificate that the client delivered last, by DNS name.",
		}, []string{"name"}),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "intercert_client_requests_total",
			Help: "Certificate requests by gRPC status code.",
		}, []string{"code"}),
		hooks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "intercert_client_hook_runs_total",
			Help: "Hook runs by DNS name and result (ok or error).",
		}, []string{"name", "result"}),
		stream: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "intercert_client_renewal_stream_connected",
			Help: "1 if the renewal stream is open.",
		}),
		lastSuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "intercert_client_last_success_timestamp_seconds",
			Help: "Time of the last certificate that the client delivered to all outputs.",
		}),
	}
	reg.MustRegister(m.expiry, m.requests, m.hooks, m.stream, m.lastSuccess)
	return m
}

// identityExpiry returns a gauge for the end of validity of the machine identity.
func identityExpiry(id *machineIdentity) prometheus.Collector {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "intercert_client_identity_expiry_timestamp_seconds",
		Help: "End of validity of the identity certificate of the machine.",
	}, func() float64 {
		if c := id.cert.Load(); c != nil && c.Leaf != nil {
			return float64(c.Leaf.NotAfter.Unix())
		}
		return 0
	})
}

// serveMetrics serves /metrics of reg on addr until ctx is canceled.
func serveMetrics(ctx context.Context, ln net.Listener, reg *prometheus.Registry, logger *slog.Logger) {
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	s := &http.Server{Handler: mux, ReadHeaderTimeout: metricsReadHeaderTimeout}
	stop := context.AfterFunc(ctx, func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metricsShutdownTimeout)
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
	})
	defer stop()
	if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.ErrorContext(ctx, "the metrics listener stopped", "error", err)
	}
}
