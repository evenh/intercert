package server

import (
	"cmp"
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/net/publicsuffix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
)

// The rate limits of Let's Encrypt. See https://letsencrypt.org/docs/rate-limits/. The CA does
// not tell how much of a limit is left, so the server counts its own orders. Orders of other
// ACME clients on the same account or domain are not in the count.
const (
	ordersLimit      = 300 // New orders for each account in 3 hours.
	ordersWindow     = 3 * time.Hour
	domainLimit      = 50 // Certificates for each registered domain in 7 days.
	duplicateLimit   = 5  // Certificates for the same name in 7 days.
	weekWindow       = 7 * 24 * time.Hour
	validationLimit  = 5 // Failed orders for each name in 1 hour.
	validationWindow = time.Hour

	insightsExpiringSoon = 30 * 24 * time.Hour
	insightsExpiringDays = 7 * 24 * time.Hour
	insightsListLength   = 10
)

// GetInsights counts the certificates, tells which expire soon, and counts the ACME orders
// against the rate limits of the CA.
func (s *AdminService) GetInsights(ctx context.Context, _ *api.GetInsightsRequest) (*api.GetInsightsResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	names, err := store.ListNames(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.GetInsightsResponse{}
	now := time.Now()
	for _, a := range allowedCertificates(ctx, names, s.certificate) {
		res.Names++
		if a.cert == nil {
			res.WithoutCertificate++
			continue
		}
		left := a.cert.NotAfter.Sub(now)
		switch {
		case left <= 0:
			res.Expired++
		case left <= insightsExpiringDays:
			res.ExpiringWeek++
			res.ExpiringMonth++
		case left <= insightsExpiringSoon:
			res.ExpiringMonth++
		}
		res.Certificates = append(res.Certificates, &api.InsightCertificate{
			DnsName: a.name, NotAfter: a.cert.NotAfter.Unix(), Machines: int32(a.machines), //nolint:gosec // A small count.
		})
	}
	certs := res.GetCertificates()
	slices.SortFunc(certs, func(a, b *api.InsightCertificate) int {
		return cmp.Or(cmp.Compare(a.GetNotAfter(), b.GetNotAfter()), strings.Compare(a.GetDnsName(), b.GetDnsName()))
	})
	res.Certificates = certs[:min(len(certs), insightsListLength)]

	events, err := store.ListACMEEvents(ctx, s.db, now.Add(-weekWindow))
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	for _, l := range acmeLimits(events, now) {
		res.Limits = append(res.Limits, l.AcmeLimit)
	}
	pauses, err := store.ListACMEPauses(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	for _, p := range pauses {
		res.Pauses = append(res.Pauses, toAPIPause(p))
	}
	orders, err := store.ListOrders(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	for _, o := range orders {
		res.Orders = append(res.Orders, toAPIOrder(o))
	}
	for _, e := range events {
		if !e.Success && len(res.GetFailures()) < insightsListLength {
			res.Failures = append(res.Failures, toAPIFailure(e))
		}
	}
	return res, nil
}

// allowedCert is a DNS name that an administrator allowed for at least one machine.
type allowedCert struct {
	name     string            // Lowercase.
	machines int               // The number of machines that can have the name.
	cert     *x509.Certificate // Nil if the server has no certificate for the name.
}

// allowedCertificates returns each name that an administrator allowed, with its certificate.
func allowedCertificates(ctx context.Context, names []store.MachineName, certificate certificateFunc) []allowedCert {
	machines := map[string]int{}
	for _, n := range names {
		if n.State == store.NameAllowed {
			machines[strings.ToLower(n.DNSName)]++
		}
	}
	out := make([]allowedCert, 0, len(machines))
	for name, count := range machines {
		cert, err := certificate(ctx, name)
		if err != nil {
			cert = nil
		}
		out = append(out, allowedCert{name: name, machines: count, cert: cert})
	}
	return out
}

// countsForCA tells whether the CA counted the order. A failure that has no ACME problem never
// reached the CA, for example an error of the DNS provider, so it does not use a limit.
func countsForCA(e store.ACMEEvent) bool { return e.Success || e.Problem != "" }

// limitCounts are the orders that the CA counted, by limit.
type limitCounts struct {
	orders                      int            // In ordersWindow.
	perDomain, perName, failure map[string]int // Certificates in weekWindow, and failed orders in validationWindow.
}

// domainOf returns the registered domain of a name. For a name that has none, it returns the name.
func domainOf(name string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(name, "*.")); err == nil {
		return d
	}
	return name
}

// countLimits counts the events against the limits. The events are the events of weekWindow.
func countLimits(events []store.ACMEEvent, now time.Time) limitCounts {
	c := limitCounts{perDomain: map[string]int{}, perName: map[string]int{}, failure: map[string]int{}}
	for _, e := range events {
		if !countsForCA(e) {
			continue
		}
		age := now.Sub(e.Time)
		if age <= ordersWindow {
			c.orders++
		}
		name := strings.ToLower(e.DNSName)
		if e.Success {
			c.perName[name]++
			c.perDomain[domainOf(name)]++
		} else if age <= validationWindow {
			c.failure[name]++
		}
	}
	return c
}

// acmeLimit is the use of a rate limit of the CA. key is the label value of
// intercert_acme_limit_used_ratio.
type acmeLimit struct {
	*api.AcmeLimit

	key string
}

// acmeLimits counts the events against the limits.
func acmeLimits(events []store.ACMEEvent, now time.Time) []acmeLimit {
	c := countLimits(events, now)
	limit := func(key, name string, used, most int, window time.Duration, counts map[string]int, what string) acmeLimit {
		l := &api.AcmeLimit{Name: name, Used: int32(used), Limit: int32(most), WindowSeconds: int64(window.Seconds())} //nolint:gosec // Small counts.
		if len(counts) > 0 {
			l.Detail = fmt.Sprintf("most for %s %s", what, topKey(counts))
		}
		return acmeLimit{AcmeLimit: l, key: key}
	}
	return []acmeLimit{
		limit("new_orders", "New orders for the account", c.orders, ordersLimit, ordersWindow, nil, ""),
		limit("certificates_per_domain", "Certificates for a registered domain", maxValue(c.perDomain), domainLimit, weekWindow, c.perDomain, "domain"),
		limit("duplicate_certificates", "Certificates for the same name", maxValue(c.perName), duplicateLimit, weekWindow, c.perName, "name"),
		limit("failed_validations", "Failed orders for a name", maxValue(c.failure), validationLimit, validationWindow, c.failure, "name"),
	}
}

func maxValue(m map[string]int) int {
	var most int
	for _, v := range m {
		most = max(most, v)
	}
	return most
}

// topKey returns the key with the largest value. For equal values it returns the first in order.
func topKey(m map[string]int) string {
	var top string
	for k, v := range m {
		if v > m[top] || (v == m[top] && (top == "" || k < top)) {
			top = k
		}
	}
	return top
}

// recordACMEEvent stores the result of an ACME order for the Insights page, and starts or ends
// the pause of the name. A failed write only goes to the log, so that it cannot stop a renewal.
func recordACMEEvent(ctx context.Context, db *sql.DB, notify *notifier, logger *slog.Logger, event string, data map[string]any) {
	if event != eventObtained && event != eventFailed {
		return
	}
	name, renewal := orderEvent(data)
	e := store.ACMEEvent{DNSName: name, Success: event == eventObtained, Renewal: renewal}
	err, _ := data["error"].(error)
	ctx, cancel := writeContext(ctx)
	defer cancel()
	if errors.Is(err, context.Canceled) {
		// The server stopped the order, so the result is not known. It does not count as a failure.
		if endErr := store.EndOrder(ctx, db, name); endErr != nil {
			logger.WarnContext(ctx, "cannot end the stopped ACME order", "dns_name", name, "error", endErr)
		}
		logger.InfoContext(ctx, "an ACME order stopped before the CA gave a result", "dns_name", name)
		return
	}
	if err != nil {
		e.Error = clip(err.Error())
		e.Problem, e.RetryAfter = acmeProblem(err)
	}
	pause, recordErr := store.RecordACMEEvent(ctx, db, e)
	if recordErr != nil {
		logger.WarnContext(ctx, "cannot record the ACME event", "dns_name", name, "error", recordErr)
		return
	}
	if pause != nil {
		logger.WarnContext(ctx, "paused the orders for the DNS name after a failed order", "dns_name", name,
			"failures", pause.Failures, "until", pause.Until.UTC().Format(time.RFC3339), "problem", e.Problem)
		notify.notify(notify.orderFailedMessage(*pause))
	}
}

// retryAfterPattern finds the time in the detail of a rate limit error of Let's Encrypt, for
// example "retry after 2026-12-20 07:12:38 UTC". The ACME client does not give the header.
var retryAfterPattern = regexp.MustCompile(`retry after (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC`)

// acmeProblem returns the ACME problem type of an error, and the time that the CA gave for a new
// try. Both are empty if the CA did not answer with an ACME problem.
func acmeProblem(err error) (string, time.Time) {
	var problem acme.Problem
	if !errors.As(err, &problem) {
		return "", time.Time{}
	}
	if problem.Type == acme.ProblemTypeRateLimited || problem.Status == http.StatusTooManyRequests {
		if m := retryAfterPattern.FindStringSubmatch(problem.Detail); m != nil {
			if t, parseErr := time.Parse("2006-01-02 15:04:05", m[1]); parseErr == nil {
				return problem.Type, t
			}
		}
	}
	return problem.Type, time.Time{}
}

// pauseBeforeOrder is the CertMagic OnEvent function that stops an order for a name that waits.
// CertMagic emits cert_obtaining before each new order and each renewal, and an error stops it.
// The error has ErrNoRetry, so that CertMagic does not try again at once. The next check of
// the expiry tries again, but only for a certificate in the cache. For the first order of the
// server certificate, serverCertificate starts a goroutine that tries again after the pause.
func pauseBeforeOrder(ctx context.Context, db *sql.DB, logger *slog.Logger, event string, data map[string]any) error {
	if event != eventObtaining {
		return nil
	}
	name, _ := orderEvent(data)
	// CertMagic gives no deadline in the background, and it waits for this function.
	ctx, cancel := writeContext(ctx)
	defer cancel()
	pause, err := store.ACMEPauseOf(ctx, db, name)
	if err != nil {
		logger.WarnContext(ctx, "cannot read the pause of the DNS name", "dns_name", name, "error", err)
		return nil // Without the count, an order is better than no certificate.
	}
	if pause == nil {
		return nil
	}
	return certmagic.ErrNoRetry{Err: errors.New(pauseText(*pause))}
}

// unusedAfter is the time without a status report after which the server stops to renew a name.
// A client reports at least once in 24 hours, so the margin covers a machine that is off for days.
const unusedAfter = 7 * 24 * time.Hour

// skipUnusedRenewal is the CertMagic OnEvent function that stops the renewal of a name that no
// approved machine uses, for example after an administrator deleted the machine. CertMagic keeps
// each name that a machine asked for until the replica stops. Without this check, the server
// renews names that nobody uses, and each order counts against the limits of the CA. The function
// also removes the name from the cache. If a machine asks for the name again, IssueCert adds it
// again. A forced renewal and the name of the server itself always continue.
func skipUnusedRenewal(
	ctx context.Context,
	db *sql.DB,
	cache *certmagic.Cache,
	serverName string,
	logger *slog.Logger,
	event string,
	data map[string]any,
) error {
	name, renewal := orderEvent(data)
	if event != eventObtaining || !renewal || data["forced"] == true ||
		strings.EqualFold(name, serverName) {
		return nil
	}
	readCtx, cancel := writeContext(ctx) // CertMagic waits for this function.
	defer cancel()
	used, err := store.NameInUse(readCtx, db, strings.ToLower(name), time.Now().Add(-unusedAfter))
	if err != nil {
		logger.WarnContext(ctx, "cannot find the machines that use the DNS name", "dns_name", name, "error", err)
		return nil // A renewal is better than a certificate that expires.
	}
	if used {
		return nil
	}
	logger.InfoContext(ctx, "no approved machine uses the DNS name, so the server does not renew it", "dns_name", name)
	// A renewal runs as a task outside the lock of the cache, so the removal cannot block.
	// ponytail: a new machine that asks for the name before its first status report can get the
	// old certificate. Its report then makes the next renewal continue.
	cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: name}})
	return certmagic.ErrNoRetry{Err: fmt.Errorf("no approved machine reported %s in the last %s", name, unusedAfter)}
}

// pauseText tells why an order waits and until when.
func pauseText(p store.ACMEPause) string {
	return fmt.Sprintf("orders for %s wait until %s after %d failed orders. The last error was: %s",
		p.DNSName, p.Until.UTC().Format(timeLayout), p.Failures, p.Reason)
}

// acmeBlocked tells why a new ACME order for the DNS name would break a rate limit of the CA, or
// returns an empty text. The events and the orders that run now are in the database, so all
// replicas count the same orders.
func acmeBlocked(ctx context.Context, db *sql.DB, dnsName string, renewal bool) (string, error) {
	pause, err := store.ACMEPauseOf(ctx, db, dnsName)
	if err != nil {
		return "", fmt.Errorf("read the pause: %w", err)
	}
	if pause != nil {
		return pauseText(*pause), nil
	}
	now := time.Now()
	events, err := store.ListACMEEvents(ctx, db, now.Add(-weekWindow))
	if err != nil {
		return "", fmt.Errorf("count the ACME orders: %w", err)
	}
	orders, err := store.ListOrders(ctx, db)
	if err != nil {
		return "", fmt.Errorf("count the ACME orders that run: %w", err)
	}
	return blockedBy(events, orders, dnsName, renewal, now), nil
}

// admitOrder is the CertMagic OnEvent function that starts the record of an order. It stops the
// order if the orders that run now and the events together use up a rate limit. The check and the
// record are atomic (see store.AdmitOrder), so two replicas cannot use the last place of a limit
// together. A failed database call does not stop the order, because an order is better than no
// certificate.
func admitOrder(ctx context.Context, db *sql.DB, logger *slog.Logger, event string, data map[string]any) error {
	if event != eventObtaining {
		return nil
	}
	name, renewal := orderEvent(data)
	ctx, cancel := writeContext(ctx) // CertMagic waits for this function.
	defer cancel()
	now := time.Now()
	why, err := store.AdmitOrder(ctx, db, name, renewal, now.Add(-weekWindow), func(events []store.ACMEEvent, orders []store.ACMEOrder) string {
		return blockedBy(events, orders, name, renewal, now)
	})
	if err != nil {
		logger.WarnContext(ctx, "cannot record the ACME order", "dns_name", name, "error", err)
		return nil
	}
	if why != "" {
		logger.WarnContext(ctx, "did not start an ACME order that would break a rate limit", "dns_name", name, "reason", why)
		return certmagic.ErrNoRetry{Err: errors.New(why)}
	}
	return nil
}

// blockedBy returns the limit that the events and the orders that run now have used up for the
// name, or an empty text. An order that runs counts as a certificate that the CA will count. The
// order of the name itself is not counted: one lock of the storage allows one order for a name.
// The CA does not count a renewal for the limits of the account and of the registered domain, so a
// renewal meets only the limit of the exact set of names (the name) and the limit of failed orders.
func blockedBy(events []store.ACMEEvent, orders []store.ACMEOrder, dnsName string, renewal bool, now time.Time) string {
	name := strings.ToLower(dnsName)
	domain := domainOf(name)
	events = slices.Clip(events) // The append must not change the array of the caller.
	for _, o := range orders {
		if o.DNSName != name {
			events = append(events, store.ACMEEvent{Time: o.Started, DNSName: o.DNSName, Success: true})
		}
	}
	c := countLimits(events, now)
	switch {
	case !renewal && c.orders >= ordersLimit:
		return fmt.Sprintf("the server made %d ACME orders in the last %s, the limit of the CA", c.orders, durationText(ordersWindow))
	case !renewal && c.perDomain[domain] >= domainLimit:
		return fmt.Sprintf("the server got %d certificates for %s in the last %s, the limit of the CA", c.perDomain[domain], domain, durationText(weekWindow))
	case c.perName[name] >= duplicateLimit:
		return fmt.Sprintf("the server got %d certificates for %s in the last %s, the limit of the CA", c.perName[name], name, durationText(weekWindow))
	case c.failure[name] >= validationLimit:
		return fmt.Sprintf("%d orders for %s failed in the last %s, the limit of the CA", c.failure[name], name, durationText(validationWindow))
	}
	return ""
}

// pruneInterval is the time between two removals of old history.
const pruneInterval = time.Hour

// pruneHistory removes the history that is older than the retention, at start and then each
// hour, until ctx is done. All replicas call it, and [store.Prune] lets only one replica work at a time.
func pruneHistory(ctx context.Context, db *sql.DB, retention time.Duration, logger *slog.Logger) {
	if retention <= 0 {
		return
	}
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		if n, err := store.Prune(ctx, db, retention); err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.WarnContext(ctx, "cannot remove old history", "error", err)
		} else if n > 0 {
			logger.InfoContext(ctx, "removed old history", "rows", n, "retention", retention.String())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ClearAcmePause removes the pause of a DNS name, so that the next request orders a certificate
// at once. Use it after the cause of the failures is gone.
func (s *AdminService) ClearAcmePause(ctx context.Context, req *api.ClearAcmePauseRequest) (*api.ClearAcmePauseResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(req.GetDnsName()))
	if !validDNSName(name) {
		return nil, status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name", req.GetDnsName())
	}
	err = s.audited(ctx, store.AdminAction{
		Actor: p.actor(), Action: "clear_acme_pause", DNSNames: []string{name}, Detail: "orders can start at once",
	}, func(tx *sql.Tx) error { return store.ClearACMEPause(ctx, tx, name) })
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	return &api.ClearAcmePauseResponse{}, nil
}
