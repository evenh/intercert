package server

import (
	"cmp"
	"context"
	"crypto/x509"
	"database/sql"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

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
	machines := map[string]int{} // The number of machines for each name that an administrator allowed.
	for _, n := range names {
		if n.State == store.NameAllowed {
			machines[strings.ToLower(n.DNSName)]++
		}
	}
	now := time.Now()
	for name, count := range machines {
		res.Names++
		cert, certErr := s.storedCert(ctx, name)
		if certErr != nil {
			res.WithoutCertificate++
			continue
		}
		left := cert.NotAfter.Sub(now)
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
			DnsName: name, NotAfter: cert.NotAfter.Unix(), Machines: int32(count), //nolint:gosec // A small count.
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
	res.Limits = acmeLimits(events, now)
	for _, e := range events {
		if !e.Success && len(res.GetFailures()) < insightsListLength {
			res.Failures = append(res.Failures, &api.AcmeFailure{Time: e.Time.Unix(), DnsName: e.DNSName, Renewal: e.Renewal, Error: e.Error})
		}
	}
	return res, nil
}

// acmeLimits counts the events against the limits. The events must have the newest first.
func acmeLimits(events []store.ACMEEvent, now time.Time) []*api.AcmeLimit {
	var orders int
	perDomain, perName, failed := map[string]int{}, map[string]int{}, map[string]int{}
	for _, e := range events {
		age := now.Sub(e.Time)
		if age <= ordersWindow {
			orders++
		}
		name := strings.ToLower(e.DNSName)
		if e.Success {
			perName[name]++
			domain, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(name, "*."))
			if err != nil {
				domain = name
			}
			perDomain[domain]++
		} else if age <= validationWindow {
			failed[name]++
		}
	}
	limit := func(name string, used, most int, window time.Duration, counts map[string]int, what string) *api.AcmeLimit {
		l := &api.AcmeLimit{Name: name, Used: int32(used), Limit: int32(most), WindowSeconds: int64(window.Seconds())} //nolint:gosec // Small counts.
		if len(counts) > 0 {
			l.Detail = fmt.Sprintf("most for %s %s", what, topKey(counts))
		}
		return l
	}
	return []*api.AcmeLimit{
		limit("New orders for the account", orders, ordersLimit, ordersWindow, nil, ""),
		limit("Certificates for a registered domain", maxValue(perDomain), domainLimit, weekWindow, perDomain, "domain"),
		limit("Certificates for the same name", maxValue(perName), duplicateLimit, weekWindow, perName, "name"),
		limit("Failed orders for a name", maxValue(failed), validationLimit, validationWindow, failed, "name"),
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

// storedCert returns the stored certificate of a name, or an error if there is none.
func (s *AdminService) storedCert(ctx context.Context, name string) (*x509.Certificate, error) {
	if s.certificate == nil {
		return nil, fs.ErrNotExist
	}
	return s.certificate(ctx, name)
}

// recordACMEEvent stores the result of an ACME order for the Insights page. A failed write only
// goes to the log, so that it cannot stop a renewal.
func recordACMEEvent(ctx context.Context, db *sql.DB, logger *slog.Logger, event string, data map[string]any) {
	if db == nil || (event != eventObtained && event != eventFailed) {
		return
	}
	name, _ := data["identifier"].(string)
	renewal, _ := data["renewal"].(bool)
	e := store.ACMEEvent{DNSName: name, Success: event == eventObtained, Renewal: renewal}
	if err, ok := data["error"].(error); ok && err != nil {
		e.Error = clip(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second) //nolint:mnd // A short deadline for one write.
	defer cancel()
	if err := store.RecordACMEEvent(ctx, db, e); err != nil {
		logger.WarnContext(ctx, "cannot record the ACME event", "dns_name", name, "error", err)
	}
}

// The CertMagic events that the server uses.
const (
	eventObtained = "cert_obtained"
	eventFailed   = "cert_failed"
)

// acmeBlocked tells why a new ACME order for the DNS name would break a rate limit of the CA, or
// returns an empty text. The events are in the database, so all replicas count the same orders.
func acmeBlocked(ctx context.Context, db *sql.DB, dnsName string) (string, error) {
	if db == nil {
		return "", nil
	}
	now := time.Now()
	events, err := store.ListACMEEvents(ctx, db, now.Add(-weekWindow))
	if err != nil {
		return "", fmt.Errorf("count the ACME orders: %w", err)
	}
	return blockedBy(events, dnsName, now), nil
}

// blockedBy returns the limit that the events have used up for the name, or an empty text.
func blockedBy(events []store.ACMEEvent, dnsName string, now time.Time) string {
	name := strings.ToLower(dnsName)
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(name, "*."))
	if err != nil {
		domain = name
	}
	var orders, inDomain, sameName, failed int
	for _, e := range events {
		age := now.Sub(e.Time)
		eName := strings.ToLower(e.DNSName)
		if age <= ordersWindow {
			orders++
		}
		if e.Success {
			sameName += btoi(eName == name)
			if d, dErr := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(eName, "*.")); (dErr == nil && d == domain) || eName == name {
				inDomain++
			}
		} else if age <= validationWindow && eName == name {
			failed++
		}
	}
	switch {
	case orders >= ordersLimit:
		return fmt.Sprintf("the server made %d ACME orders in the last 3 hours, the limit of the CA", orders)
	case inDomain >= domainLimit:
		return fmt.Sprintf("the server got %d certificates for %s in the last 7 days, the limit of the CA", inDomain, domain)
	case sameName >= duplicateLimit:
		return fmt.Sprintf("the server got %d certificates for %s in the last 7 days, the limit of the CA", sameName, name)
	case failed >= validationLimit:
		return fmt.Sprintf("%d orders for %s failed in the last hour, the limit of the CA", failed, name)
	}
	return ""
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// pruneInterval is the time between two removals of old history.
const pruneInterval = time.Hour

// pruneHistory removes the history that is older than the retention, at start and then each
// hour, until ctx is done. All replicas do it. The work is safe to repeat.
func pruneHistory(ctx context.Context, db *sql.DB, retention time.Duration, logger *slog.Logger) {
	if db == nil || retention <= 0 {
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
