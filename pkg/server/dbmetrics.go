package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/tlscheck"
)

// snapshotTTL is the time that a scrape can reuse the numbers of the last scrape. The numbers
// need many reads from the database, and a scrape every 15 seconds is usual.
const snapshotTTL = 30 * time.Second

// Certificate states for intercert_certificates.
const (
	certValid   = "valid"
	certExpired = "expired"
	certMissing = "missing"
)

// certMetrics are the numbers of one scrape. The labels have a name or a fixed state. No label
// has a serial number or a fingerprint, so the cardinality is the number of DNS names.
type certMetrics struct {
	expiry   map[string]time.Time // The end of validity of the certificate of each allowed name.
	start    map[string]time.Time // The start of validity of the certificate of each allowed name.
	renewal  map[string]time.Time // The time when CertMagic starts to renew.
	states   map[string]float64
	machines map[string]float64
	online   float64
	statuses map[string]float64
	limits   map[string]float64 // The use of each rate limit of the CA, by key.
	pauses   map[string]time.Time
	names    map[string]float64
	pending  int // Replaced certificates that the CA did not revoke yet.
}

// dbCollector reads the state from the database. All replicas give the same values, so
// dashboards and alerts must use max() and not sum().
type dbCollector struct {
	db          *sql.DB
	certificate certificateFunc
	logger      *slog.Logger
	descs       dbDescs

	mu       sync.Mutex
	cached   *certMetrics
	cachedAt time.Time
}

// dbDescs are the descriptors of the metrics of dbCollector.
type dbDescs struct {
	machines, online, names, expiry, start, renewal, states, statuses, limit, paused, pauseTime, pending *prometheus.Desc
}

func newDBCollector(db *sql.DB, certificate certificateFunc, logger *slog.Logger) *dbCollector {
	d := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("intercert_"+name, help, labels, nil)
	}
	return &dbCollector{
		db: db, certificate: certificate, logger: logger,
		descs: dbDescs{
			machines:  d("machines", "Machines by state.", "state"),
			online:    d("machines_online", "Machines that the server saw in the last minute."),
			names:     d("policy_names", "DNS names that wait for or have a decision of an administrator, by state.", "state"),
			expiry:    d("certificate_expiry_timestamp_seconds", "End of validity of the certificate of each allowed DNS name.", "name"),
			start:     d("certificate_start_timestamp_seconds", "Start of validity of the certificate of each allowed DNS name.", "name"),
			renewal:   d("certificate_renewal_timestamp_seconds", "Time when CertMagic starts to renew the certificate of each allowed DNS name.", "name"),
			states:    d("certificates", "Allowed DNS names by the state of their certificate: valid, expired or missing.", "state"),
			statuses:  d("machine_certificates", "Certificates on machines by state: current, delivered, outdated, check_failed or unknown.", "state"),
			limit:     d("acme_limit_used_ratio", "Estimate of the use of a rate limit of the ACME CA, from 0 to 1 and more.", "limit"),
			paused:    d("acme_paused_names", "DNS names that wait after a failed ACME order."),
			pauseTime: d("acme_pause_until_timestamp_seconds", "End of the wait after a failed ACME order, for each DNS name that waits.", "name"),
			pending:   d("pending_revocations", "Replaced certificates that the CA did not revoke yet."),
		},
	}
}

func (c *dbCollector) Describe(ch chan<- *prometheus.Desc) {
	d := c.descs
	for _, desc := range []*prometheus.Desc{
		d.machines, d.online, d.names, d.expiry, d.start, d.renewal, d.states, d.statuses, d.limit, d.paused, d.pauseTime, d.pending,
	} {
		ch <- desc
	}
}

func (c *dbCollector) Collect(ch chan<- prometheus.Metric) {
	// The Collector interface has no ctx.
	ctx, cancel := context.WithTimeout(context.Background(), collectTimeout)
	defer cancel()
	m, err := c.snapshot(ctx)
	if err != nil {
		c.logger.WarnContext(ctx, "cannot collect the metrics from the database", "error", err)
		return
	}
	gauge := func(desc *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, v, labels...)
	}
	d := c.descs
	for state, n := range m.machines {
		gauge(d.machines, n, state)
	}
	gauge(d.online, m.online)
	for state, n := range m.names {
		gauge(d.names, n, state)
	}
	for name, t := range m.expiry {
		gauge(d.expiry, float64(t.Unix()), name)
	}
	for name, t := range m.start {
		gauge(d.start, float64(t.Unix()), name)
	}
	for name, t := range m.renewal {
		gauge(d.renewal, float64(t.Unix()), name)
	}
	for state, n := range m.states {
		gauge(d.states, n, state)
	}
	for state, n := range m.statuses {
		gauge(d.statuses, n, state)
	}
	for key, ratio := range m.limits {
		gauge(d.limit, ratio, key)
	}
	gauge(d.paused, float64(len(m.pauses)))
	for name, t := range m.pauses {
		gauge(d.pauseTime, float64(t.Unix()), name)
	}
	gauge(d.pending, float64(m.pending))
}

// snapshot returns the numbers of the last scrape if they are new enough.
func (c *dbCollector) snapshot(ctx context.Context) (*certMetrics, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && time.Since(c.cachedAt) < snapshotTTL {
		return c.cached, nil
	}
	m, err := c.read(ctx)
	if err != nil {
		return nil, err
	}
	c.cached, c.cachedAt = m, time.Now()
	return m, nil
}

func (c *dbCollector) read(ctx context.Context) (*certMetrics, error) {
	machines, err := store.ListMachines(ctx, c.db)
	if err != nil {
		return nil, fmt.Errorf("list the machines: %w", err)
	}
	names, err := store.ListNames(ctx, c.db)
	if err != nil {
		return nil, fmt.Errorf("list the names: %w", err)
	}
	m := &certMetrics{
		machines: map[string]float64{
			string(store.MachinePending): 0, string(store.MachineApproved): 0,
			string(store.MachineDenied): 0, string(store.MachineRevoked): 0,
		},
		names:    map[string]float64{string(store.NamePending): 0},
		states:   map[string]float64{certValid: 0, certExpired: 0, certMissing: 0},
		statuses: map[string]float64{}, limits: map[string]float64{},
		expiry: map[string]time.Time{}, start: map[string]time.Time{}, renewal: map[string]time.Time{}, pauses: map[string]time.Time{},
	}
	for _, mc := range machines {
		m.machines[string(mc.State)]++
		if online(mc.LastSeen) {
			m.online++
		}
	}
	for _, n := range names {
		m.names[string(n.State)]++
	}
	certs := c.readCertificates(ctx, names, m)
	if err = c.readStatuses(ctx, certs, m); err != nil {
		return nil, err
	}
	events, err := store.ListACMEEvents(ctx, c.db, time.Now().Add(-weekWindow))
	if err != nil {
		return nil, fmt.Errorf("list the ACME events: %w", err)
	}
	for _, l := range acmeLimits(events, time.Now()) {
		m.limits[l.key] = float64(l.GetUsed()) / float64(l.GetLimit())
	}
	pauses, err := store.ListACMEPauses(ctx, c.db)
	if err != nil {
		return nil, fmt.Errorf("list the pauses: %w", err)
	}
	for _, p := range pauses {
		m.pauses[p.DNSName] = p.Until
	}
	if m.pending, err = store.CountPendingRevocations(ctx, c.db); err != nil {
		return nil, err
	}
	return m, nil
}

// readCertificates fills the expiry, the renewal and the states of the names that an
// administrator allowed. It returns the certificates by name.
func (c *dbCollector) readCertificates(ctx context.Context, names []store.MachineName, m *certMetrics) map[string]*x509.Certificate {
	certs := map[string]*x509.Certificate{}
	for _, a := range allowedCertificates(ctx, names, c.certificate) {
		cert := a.cert
		if cert == nil {
			m.states[certMissing]++
			continue
		}
		certs[a.name] = cert
		m.expiry[a.name] = cert.NotAfter
		m.start[a.name] = cert.NotBefore
		// intercert does not set RenewalWindowRatio, so CertMagic uses its default. A renewal that
		// the CA asks for with ARI can come earlier.
		window := time.Duration(float64(cert.NotAfter.Sub(cert.NotBefore)) * certmagic.DefaultRenewalWindowRatio)
		m.renewal[a.name] = cert.NotAfter.Add(-window)
		if time.Now().After(cert.NotAfter) {
			m.states[certExpired]++
		} else {
			m.states[certValid]++
		}
	}
	return certs
}

// readStatuses counts the certificates on the machines by state.
func (c *dbCollector) readStatuses(ctx context.Context, certs map[string]*x509.Certificate, m *certMetrics) error {
	for _, state := range []string{stateCurrent, stateDelivered, stateOutdated, stateCheckFailed, stateUnknown} {
		m.statuses[strings.ReplaceAll(state, " ", "_")] = 0
	}
	statuses, err := store.ListAllStatus(ctx, c.db)
	if err != nil {
		return fmt.Errorf("list the statuses: %w", err)
	}
	for _, s := range statuses {
		api := toAPIStatus(s)
		name := strings.ToLower(s.DNSName)
		cert, known := certs[name]
		if !known {
			// A name that is not allowed is read once. A name without a certificate is remembered.
			var certErr error
			if cert, certErr = c.certificate(ctx, name); certErr != nil {
				cert = nil
			}
			certs[name] = cert
		}
		if cert != nil {
			api.Current = tlscheck.Info(cert)
		}
		m.statuses[strings.ReplaceAll(certState(api), " ", "_")]++
	}
	return nil
}
