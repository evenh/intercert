package client

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"math"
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
	start       *prometheus.GaugeVec
	requests    *prometheus.CounterVec
	hooks       *prometheus.CounterVec
	stream      prometheus.Gauge
	lastSuccess prometheus.Gauge
}

func newMetrics(reg prometheus.Registerer) *metrics {
	certLabels := []string{"name"} // The label of the metrics of a certificate.
	m := &metrics{
		expiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "intercert_client_certificate_expiry_timestamp_seconds",
			Help: "End of validity of the certificate that the client delivered last, by DNS name.",
		}, certLabels),
		start: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "intercert_client_certificate_start_timestamp_seconds",
			Help: "Start of validity of the certificate that the client delivered last, by DNS name.",
		}, certLabels),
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
	reg.MustRegister(m.expiry, m.start, m.requests, m.hooks, m.stream, m.lastSuccess)
	return m
}

// identityGauges returns gauges for the start and the end of validity of the machine identity.
func identityGauges(id *machineIdentity) []prometheus.Collector {
	gauge := func(name, help string, t func(*x509.Certificate) time.Time) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, func() float64 {
			if c := id.cert.Load(); c != nil && c.Leaf != nil {
				return float64(t(c.Leaf).Unix())
			}
			return math.NaN() // No identity yet. An alert rule gives no result for NaN.
		})
	}
	return []prometheus.Collector{
		gauge("intercert_client_identity_start_timestamp_seconds", "Start of validity of the identity certificate of the machine.",
			func(c *x509.Certificate) time.Time { return c.NotBefore }),
		gauge("intercert_client_identity_expiry_timestamp_seconds", "End of validity of the identity certificate of the machine.",
			func(c *x509.Certificate) time.Time { return c.NotAfter }),
	}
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
