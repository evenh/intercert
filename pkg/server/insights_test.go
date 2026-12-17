package server

import (
	"context"
	"crypto/x509"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestACMELimits makes sure that each limit counts the right events in the right window.
func TestACMELimits(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ev := func(ago time.Duration, name string, ok bool) store.ACMEEvent {
		return store.ACMEEvent{Time: now.Add(-ago), DNSName: name, Success: ok}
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
	if err := store.RecordACMEEvent(ctx, db, store.ACMEEvent{DNSName: "none.example.com", Error: "DNS timeout"}); err != nil {
		t.Fatal(err)
	}
	s := NewAdminService(db, certificate, nil, nil, slog.New(slog.DiscardHandler))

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
			out = append(out, store.ACMEEvent{Time: now.Add(-ago), DNSName: name, Success: ok})
		}
		return out
	}
	for _, tt := range []struct {
		name   string
		events []store.ACMEEvent
		target string
		want   string // A part of the reason. Empty if no limit blocks.
	}{
		{"none", many(3, "a.example.com", true, time.Minute), "a.example.com", ""},
		{"orders", many(ordersLimit, "x.example.org", true, time.Minute), "a.example.com", "last 3 hours"},
		{"old orders", many(ordersLimit, "x.example.org", true, 4*time.Hour), "a.example.com", ""},
		{"domain", many(domainLimit, "b.example.com", true, 24*time.Hour), "a.example.com", "certificates for example.com"},
		{"other domain", many(domainLimit, "b.example.net", true, 24*time.Hour), "a.example.com", ""},
		{"same name", many(duplicateLimit, "A.example.com", true, 24*time.Hour), "a.example.com", "certificates for a.example.com"},
		{"failed", many(validationLimit, "a.example.com", false, 10*time.Minute), "a.example.com", "failed in the last hour"},
		{"failed other name", many(validationLimit, "b.example.com", false, 10*time.Minute), "a.example.com", ""},
		{"failed long ago", many(validationLimit, "a.example.com", false, 2*time.Hour), "a.example.com", ""},
	} {
		got := blockedBy(tt.events, tt.target, now)
		if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%s: blockedBy = %q, want %q", tt.name, got, tt.want)
		}
	}
}
