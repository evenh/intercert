package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestACMELimits makes sure that each limit counts the right events in the right window.
func TestACMELimits(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ev := func(ago time.Duration, name string, ok bool) store.ACMEEvent {
		return store.ACMEEvent{Time: now.Add(-ago), DNSName: name, Success: ok, Problem: failProblem(ok)}
	}
	events := []store.ACMEEvent{
		ev(time.Minute, "a.example.com", true),
		ev(time.Hour, "b.example.com", true),
		ev(4*time.Hour, "a.example.com", true),    // Outside the window of 3 hours.
		ev(2*24*time.Hour, "a.example.com", true), // Inside 7 days.
		ev(10*time.Minute, "x.example.org", false),
		ev(20*time.Minute, "x.example.org", false),
		ev(2*time.Hour, "x.example.org", false), // Outside the window of 1 hour.
		ev(time.Minute, "*.wild.co.uk", true),
	}
	want := map[string]int{
		"New orders for the account":           6, // All but the two old successes and the old failure.
		"Certificates for a registered domain": 4, // example.com has four.
		"Certificates for the same name":       3, // a.example.com has three.
		"Failed orders for a name":             2,
	}
	got := acmeLimits(events, now)
	if len(got) != len(want) {
		t.Fatalf("limits = %d, want %d", len(got), len(want))
	}
	for _, l := range got {
		if int(l.GetUsed()) != want[l.GetName()] {
			t.Errorf("%s: used = %d, want %d", l.GetName(), l.GetUsed(), want[l.GetName()])
		}
	}
	if d := got[1].GetDetail(); !strings.Contains(d, "example.com") {
		t.Errorf("detail = %q, want the registered domain", d)
	}
	if lvl := limitLevel(&api.AcmeLimit{Used: 4, Limit: 5}); lvl != "warn" {
		t.Errorf("4 of 5 = %s, want warn", lvl)
	}
	if lvl := limitLevel(&api.AcmeLimit{Used: 5, Limit: 5}); lvl != "danger" {
		t.Errorf("5 of 5 = %s, want danger", lvl)
	}
	if lvl := limitLevel(&api.AcmeLimit{Used: 1, Limit: 5}); lvl != "ok" {
		t.Errorf("1 of 5 = %s, want ok", lvl)
	}
}

// TestGetInsights makes sure that the counts of the certificates and the limits are right, and
// that a viewer can read them.
func TestGetInsights(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	names := []string{"soon.example.com", "later.example.com", "none.example.com"}
	if err := store.DecideNames(ctx, db, "m1", store.NameAllowed, names); err != nil {
		t.Fatal(err)
	}
	expiry := map[string]time.Time{
		"soon.example.com":  time.Now().Add(3 * 24 * time.Hour),
		"later.example.com": time.Now().Add(20 * 24 * time.Hour),
	}
	certificate := func(_ context.Context, name string) (*x509.Certificate, error) {
		if t, ok := expiry[name]; ok {
			return &x509.Certificate{NotAfter: t}, nil
		}
		return nil, fs.ErrNotExist
	}
	if _, err := store.RecordACMEEvent(ctx, db, store.ACMEEvent{DNSName: "none.example.com", Error: "DNS timeout"}); err != nil {
		t.Fatal(err)
	}
	s := NewAdminService(db, certificate, localChecks(), nil, slog.New(slog.DiscardHandler))

	_, err := s.GetInsights(ctx, &api.GetInsightsRequest{})
	wantCode(t, "no principal", err, codes.Unauthenticated)
	res, err := s.GetInsights(withPrincipal(ctx, roleViewer), &api.GetInsightsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetNames() != 3 || res.GetWithoutCertificate() != 1 || res.GetExpiringWeek() != 1 || res.GetExpiringMonth() != 2 || res.GetExpired() != 0 {
		t.Errorf("counts = %v", res)
	}
	if len(res.GetCertificates()) != 2 || res.GetCertificates()[0].GetDnsName() != "soon.example.com" {
		t.Errorf("certificates = %v, want the soonest first", res.GetCertificates())
	}
	if len(res.GetFailures()) != 1 || res.GetFailures()[0].GetError() != "DNS timeout" || len(res.GetLimits()) != 4 {
		t.Errorf("failures = %v, limits = %v", res.GetFailures(), res.GetLimits())
	}
}

// TestUIInsights makes sure that the page shows for a viewer.
func TestUIInsights(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	_, viewer := u.login([]string{"intercert.read"})
	if res, _ := u.request(http.MethodGet, "/insights", nil, url.Values(nil)); res.StatusCode == http.StatusOK {
		t.Errorf("/insights without a session = %d, want a redirect", res.StatusCode)
	}
	_, admin := u.login([]string{"intercert.admin"})
	if res, _ := u.request(http.MethodPost, "/insights/pauses/web.example.com/clear", viewer, url.Values{}); res.StatusCode != http.StatusForbidden {
		t.Errorf("clear a pause as viewer = %d, want 403", res.StatusCode)
	}
	if res, _ := u.request(http.MethodPost, "/insights/pauses/web.example.com/clear", admin, url.Values{}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("clear a pause as admin = %d, want a redirect", res.StatusCode)
	}
	res, body := u.request(http.MethodGet, "/insights", viewer, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "ACME rate limits") || !strings.Contains(body, "New orders for the account") {
		t.Errorf("/insights = %d, want the limits", res.StatusCode)
	}
}

// TestBlockedBy makes sure that each limit of the CA blocks a new order for the right names.
func TestBlockedBy(t *testing.T) {
	t.Parallel()
	now := time.Now()
	many := func(n int, name string, ok bool, ago time.Duration) []store.ACMEEvent {
		var out []store.ACMEEvent
		for range n {
			out = append(out, store.ACMEEvent{Time: now.Add(-ago), DNSName: name, Success: ok, Problem: failProblem(ok)})
		}
		return out
	}
	for _, tt := range []struct {
		name   string
		events []store.ACMEEvent
		orders []store.ACMEOrder // The orders that run now.
		target string
		want   string // A part of the reason. Empty if no limit blocks.
	}{
		{"none", many(3, "a.example.com", true, time.Minute), nil, "a.example.com", ""},
		{"orders", many(ordersLimit, "x.example.org", true, time.Minute), nil, "a.example.com", "last 3 hours"},
		{"old orders", many(ordersLimit, "x.example.org", true, 4*time.Hour), nil, "a.example.com", ""},
		{"domain", many(domainLimit, "b.example.com", true, 24*time.Hour), nil, "a.example.com", "certificates for example.com"},
		{"other domain", many(domainLimit, "b.example.net", true, 24*time.Hour), nil, "a.example.com", ""},
		{"same name", many(duplicateLimit, "A.example.com", true, 24*time.Hour), nil, "a.example.com", "certificates for a.example.com"},
		{"failed", many(validationLimit, "a.example.com", false, 10*time.Minute), nil, "a.example.com", "failed in the last 1 hour"},
		{"failed other name", many(validationLimit, "b.example.com", false, 10*time.Minute), nil, "a.example.com", ""},
		{"failed before the CA", many2NoProblem(validationLimit, "a.example.com", 10*time.Minute), nil, "a.example.com", ""},
		{"failed long ago", many(validationLimit, "a.example.com", false, 2*time.Hour), nil, "a.example.com", ""},
		{"running orders fill the domain", many(domainLimit-1, "b.example.com", true, 24*time.Hour),
			[]store.ACMEOrder{{DNSName: "c.example.com", Started: now}}, "a.example.com", "certificates for example.com"},
		{"running order of the name itself", many(domainLimit-1, "b.example.com", true, 24*time.Hour),
			[]store.ACMEOrder{{DNSName: "a.example.com", Started: now}}, "a.example.com", ""},
	} {
		got := blockedBy(tt.events, tt.orders, tt.target, false, now)
		if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%s: blockedBy = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestBlockedByRenewal makes sure that a renewal does not meet the limits of the account and of the
// registered domain, but meets the limit of the exact set of names and the limit of failed orders.
func TestBlockedByRenewal(t *testing.T) {
	t.Parallel()
	now := time.Now()
	many := func(n int, name string, ok bool) []store.ACMEEvent {
		var out []store.ACMEEvent
		for range n {
			out = append(out, store.ACMEEvent{Time: now.Add(-time.Minute), DNSName: name, Success: ok, Problem: failProblem(ok)})
		}
		return out
	}
	for _, tt := range []struct {
		name    string
		events  []store.ACMEEvent
		blocked bool // For a renewal. A new order is blocked in each row.
	}{
		{"domain", many(domainLimit, "b.example.com", true), false},
		{"account", many(ordersLimit, "x.example.org", true), false},
		{"name", many(duplicateLimit, "a.example.com", true), true},
		{"failed", many(validationLimit, "a.example.com", false), true},
	} {
		if got := blockedBy(tt.events, nil, "a.example.com", true, now); (got != "") != tt.blocked {
			t.Errorf("%s: blockedBy for a renewal = %q, want blocked %t", tt.name, got, tt.blocked)
		}
		if got := blockedBy(tt.events, nil, "a.example.com", false, now); got == "" {
			t.Errorf("%s: blockedBy for a new order gave no limit", tt.name)
		}
	}
}

// TestRenewalsAreNotBlocked makes sure that renewals of names in one domain are admitted beyond
// the limit of the domain, because the CA does not count a renewal for that limit.
func TestRenewalsAreNotBlocked(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var events []store.ACMEEvent
	for i := range domainLimit + 5 {
		events = append(events, store.ACMEEvent{Time: now.Add(-time.Hour), DNSName: fmt.Sprintf("n%d.example.com", i), Success: true, Renewal: true})
	}
	for i := range domainLimit + 5 {
		name := fmt.Sprintf("n%d.example.com", i)
		if got := blockedBy(events, nil, name, true, now); got != "" {
			t.Fatalf("renewal of %s blocked: %q", name, got)
		}
	}
	if got := blockedBy(events, nil, "new.example.com", false, now); got == "" {
		t.Error("a new order beyond the limit of the domain must be blocked")
	}
}

// TestStoppedOrderGivesNoPause makes sure that an order that the server stopped (context.Canceled)
// writes no failed event and no pause, and that the record of the running order goes away.
func TestStoppedOrderGivesNoPause(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	logger := slog.New(slog.DiscardHandler)
	const name = "stop.example.com"
	data := map[string]any{"identifier": name, "renewal": true}
	if err := admitOrder(ctx, db, logger, "cert_obtaining", data); err != nil {
		t.Fatal(err)
	}
	if orders, err := store.ListOrders(ctx, db); err != nil || len(orders) != 1 {
		t.Fatalf("orders before = %v, %v, want 1", orders, err)
	}
	data["error"] = fmt.Errorf("obtain: %w", context.Canceled)
	recordACMEEvent(ctx, db, nil, logger, "cert_failed", data)
	if pause, err := store.ACMEPauseOf(ctx, db, name); err != nil || pause != nil {
		t.Errorf("pause = %v, %v, want none", pause, err)
	}
	if events, err := store.ListACMEEvents(ctx, db, time.Now().Add(-time.Hour)); err != nil || len(events) != 0 {
		t.Errorf("events = %v, %v, want none", events, err)
	}
	if orders, err := store.ListOrders(ctx, db); err != nil || len(orders) != 0 {
		t.Errorf("orders after = %v, %v, want none", orders, err)
	}
}

// failProblem gives an ACME problem to a failed event, so that the CA counts it.
func failProblem(ok bool) string {
	if ok {
		return ""
	}
	return acme.ProblemTypeDNS
}

// many2NoProblem makes failed events that never reached the CA.
func many2NoProblem(n int, name string, ago time.Duration) []store.ACMEEvent {
	var out []store.ACMEEvent
	for range n {
		out = append(out, store.ACMEEvent{Time: time.Now().Add(-ago), DNSName: name})
	}
	return out
}

// TestAcmeProblem makes sure that the problem type and the time of the CA come from the error.
func TestAcmeProblem(t *testing.T) {
	t.Parallel()
	detail := "too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-12-20 07:12:38 UTC: see https://letsencrypt.org/docs/rate-limits/"
	err := fmt.Errorf("obtain: %w", acme.Problem{Type: acme.ProblemTypeRateLimited, Status: http.StatusTooManyRequests, Detail: detail})
	typ, at := acmeProblem(err)
	if typ != acme.ProblemTypeRateLimited || !at.Equal(time.Date(2026, 12, 20, 7, 12, 38, 0, time.UTC)) {
		t.Errorf("acmeProblem = %q, %v, want rateLimited and the retry time", typ, at)
	}
	if typ, at = acmeProblem(errors.New("dns provider: timeout")); typ != "" || !at.IsZero() {
		t.Errorf("acmeProblem of a local error = %q, %v, want empty", typ, at)
	}
	if typ, at = acmeProblem(acme.Problem{Type: acme.ProblemTypeDNS, Detail: "no TXT record"}); typ != acme.ProblemTypeDNS || !at.IsZero() {
		t.Errorf("acmeProblem without a time = %q, %v", typ, at)
	}
}

// TestPauseBeforeOrder makes sure that a failed order stops the next order of the name, that the
// stop has ErrNoRetry, and that a success and an administrator end it.
func TestPauseBeforeOrder(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	logger := slog.New(slog.DiscardHandler)
	obtaining := map[string]any{"identifier": "web.example.com"}
	if err := pauseBeforeOrder(ctx, db, logger, "cert_obtaining", obtaining); err != nil {
		t.Fatalf("before a failure: %v", err)
	}
	recordACMEEvent(ctx, db, nil, logger, "cert_failed", map[string]any{
		"identifier": "web.example.com", "renewal": true, "error": acme.Problem{Type: acme.ProblemTypeDNS, Detail: "no TXT record"},
	})
	err := pauseBeforeOrder(ctx, db, logger, "cert_obtaining", obtaining)
	var noRetry certmagic.ErrNoRetry
	if !errors.As(err, &noRetry) || !strings.Contains(err.Error(), "wait until") {
		t.Fatalf("after a failure: %v, want ErrNoRetry that tells the time", err)
	}
	if err = pauseBeforeOrder(ctx, db, logger, "cert_obtained", obtaining); err != nil {
		t.Errorf("other events must pass: %v", err)
	}
	if why, blockErr := acmeBlocked(ctx, db, "WEB.example.com", false); blockErr != nil || !strings.Contains(why, "wait until") {
		t.Errorf("acmeBlocked = %q, %v, want the pause", why, blockErr)
	}
	recordACMEEvent(ctx, db, nil, logger, "cert_obtained", map[string]any{"identifier": "web.example.com"})
	if err = pauseBeforeOrder(ctx, db, logger, "cert_obtaining", obtaining); err != nil {
		t.Errorf("after a success: %v, want no pause", err)
	}

	// An administrator ends the pause, and the audit has an entry.
	recordACMEEvent(ctx, db, nil, logger, "cert_failed", map[string]any{"identifier": "web.example.com", "error": errors.New("local")})
	s := newTestAdmin(db, logger)
	if _, err = s.ClearAcmePause(withPrincipal(ctx, roleViewer), &api.ClearAcmePauseRequest{DnsName: "web.example.com"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("clear as viewer = %v, want PermissionDenied", err)
	}
	if _, err = s.ClearAcmePause(withPrincipal(ctx, roleAdmin), &api.ClearAcmePauseRequest{DnsName: "web.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err = pauseBeforeOrder(ctx, db, logger, "cert_obtaining", obtaining); err != nil {
		t.Errorf("after the clear: %v, want no pause", err)
	}
	assertAudit(t, db, map[string]int{"clear_acme_pause": 1})
}

// TestSkipUnusedRenewal makes sure that the server renews a name only if an approved machine
// reported it, and that a forced renewal and the name of the server always continue.
func TestSkipUnusedRenewal(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	logger := slog.New(slog.DiscardHandler)
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return nil, errors.New("unused") },
	})
	t.Cleanup(cache.Stop)
	m := approvedMachines(t, db, 1)[0]
	renewal := func(name string, forced bool) error {
		return skipUnusedRenewal(ctx, db, cache, "server.example.com", logger, "cert_obtaining",
			map[string]any{"identifier": name, "renewal": true, "forced": forced})
	}
	var noRetry certmagic.ErrNoRetry
	if err := renewal("old.example.com", false); !errors.As(err, &noRetry) {
		t.Errorf("renewal of a name that no machine uses = %v, want ErrNoRetry", err)
	}
	for name, forced := range map[string]bool{"old.example.com": true, "SERVER.example.com": false} {
		if err := renewal(name, forced); err != nil {
			t.Errorf("renewal of %s, forced %v = %v, want nil", name, forced, err)
		}
	}
	if err := skipUnusedRenewal(ctx, db, cache, "", logger, "cert_obtaining", map[string]any{"identifier": "new.example.com"}); err != nil {
		t.Errorf("a first order = %v, want nil", err)
	}
	if err := store.ReportStatus(ctx, db, []store.CertificateStatus{{MachineID: m.ID, DNSName: "used.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := renewal("used.example.com", false); err != nil {
		t.Errorf("renewal of a name that a machine uses = %v, want nil", err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE machines SET state = 'denied'"); err != nil {
		t.Fatal(err)
	}
	if err := renewal("used.example.com", false); !errors.As(err, &noRetry) {
		t.Errorf("renewal of a name of a denied machine = %v, want ErrNoRetry", err)
	}
}
