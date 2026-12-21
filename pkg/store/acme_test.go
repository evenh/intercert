package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestACMEEvents makes sure that the events come back newest first, and that the time limits the
// list.
func TestACMEEvents(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if _, err := RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "a.example.com", Success: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "b.example.com", Renewal: true, Error: "dns timeout", Problem: "dns"}); err != nil {
		t.Fatal(err)
	}
	events, err := ListACMEEvents(ctx, db, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].DNSName != "b.example.com" || events[0].Success || !events[0].Renewal || events[0].Error != "dns timeout" || events[0].Problem != "dns" ||
		events[1].DNSName != "a.example.com" || !events[1].Success {
		t.Errorf("events = %+v, want b (failed renewal) then a (obtained); old.example.com must be gone", events)
	}
}

func TestAdmissionCountsOrderThroughCompletion(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	const name = "active.example.com"
	if err := StartOrder(ctx, db, name, false); err != nil {
		t.Fatal(err)
	}
	event := ACMEEvent{DNSName: name, Success: true}
	since := time.Now().Add(-time.Hour)
	count := func(events []ACMEEvent, orders []ACMEOrder) string {
		if len(events)+len(orders) == 1 {
			return "limit reached"
		}
		return ""
	}
	admit := func(blocked func([]ACMEEvent, []ACMEOrder) string) {
		t.Helper()
		why, err := AdmitOrder(ctx, db, "new.example.com", false, since, blocked)
		if err != nil || why != "limit reached" {
			t.Fatalf("admission = %q, %v, want limit reached", why, err)
		}
	}
	admit(func(events []ACMEEvent, orders []ACMEOrder) string {
		// Admission still holds the lock while it decides if a place is free.
		finishCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, err := RecordACMEEvent(finishCtx, db, event); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("completion during admission = %v, want deadline exceeded", err)
		}
		return count(events, orders)
	})
	if _, err := RecordACMEEvent(ctx, db, event); err != nil {
		t.Fatal(err)
	}
	admit(count)
}

// TestAllowOrder makes sure that a machine has a limited number of names in a window, that a
// name that it asked for before does not count again, and that machines count apart.
func TestAllowOrder(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for i := range 3 {
		if ok, err := AllowOrder(ctx, db, "m1", fmt.Sprintf("n%d.example.com", i), 3, time.Hour); err != nil || !ok {
			t.Fatalf("order %d = %v, %v, want allowed", i, ok, err)
		}
	}
	if ok, err := AllowOrder(ctx, db, "m1", "n3.example.com", 3, time.Hour); err != nil || ok {
		t.Errorf("fourth name = %v, %v, want refused", ok, err)
	}
	if ok, err := AllowOrder(ctx, db, "m1", "N0.example.com", 3, time.Hour); err != nil || !ok {
		t.Errorf("first name again = %v, %v, want allowed: a retry does not use the limit", ok, err)
	}
	if ok, err := AllowOrder(ctx, db, "m2", "n3.example.com", 3, time.Hour); err != nil || !ok {
		t.Errorf("order of another machine = %v, %v, want allowed", ok, err)
	}
}

// TestPrune makes sure that Prune removes the old history of each table and keeps the new.
func TestPrune(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for _, q := range []string{
		"INSERT INTO admin_audit (occurred_at, actor, admin_action, machine_id) VALUES (now() - interval '100 days', 'a', 'old', ''), (now(), 'a', 'new', '')",
		"INSERT INTO acme_events (occurred_at, dns_name, success, renewal) VALUES (now() - interval '100 days', 'old', true, false), (now(), 'new', true, false)",
		"INSERT INTO machine_orders (machine_id, dns_name, ordered_at) VALUES ('old', 'a', now() - interval '100 days'), ('new', 'b', now())",
		"INSERT INTO renew_claims (dns_name, claimed) VALUES ('old', now() - interval '100 days'), ('new', now())",
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	n, err := Prune(ctx, db, 90*24*time.Hour)
	if err != nil || n != 4 {
		t.Fatalf("Prune = %d, %v, want 4 rows", n, err)
	}
	for _, table := range []string{"admin_audit", "acme_events", "machine_orders", "renew_claims"} {
		var count int
		if err = db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 1 {
			t.Errorf("%s has %d rows, %v, want only the new row", table, count, err)
		}
	}
}

// TestACMEPauses makes sure that the wait grows with each failure, that a time from the CA
// can make it longer but not shorter, and that a success and a clear end it.
func TestACMEPauses(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	fail := func(hint time.Time) *ACMEPause {
		t.Helper()
		p, err := RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "Web.example.com", Error: "boom", RetryAfter: hint})
		if err != nil || p == nil {
			t.Fatalf("failure = %v, %v, want a pause", p, err)
		}
		return p
	}
	near := func(got time.Time, want time.Duration) bool {
		return got.Sub(time.Now().Add(want)).Abs() < time.Minute
	}
	if p := fail(time.Time{}); p.Failures != 1 || !near(p.Until, PauseBase) || p.DNSName != "web.example.com" {
		t.Errorf("first failure = %+v, want %s", p, PauseBase)
	}
	if p := fail(time.Time{}); p.Failures != 2 || !near(p.Until, 2*PauseBase) {
		t.Errorf("second failure = %+v, want %s", p, 2*PauseBase)
	}
	if p := fail(time.Now().Add(5 * time.Hour)); !near(p.Until, 5*time.Hour) {
		t.Errorf("a later time from the CA = %+v, want 5h", p)
	}
	if p := fail(time.Now().Add(time.Minute)); !near(p.Until, 8*PauseBase) {
		t.Errorf("an earlier time from the CA = %+v, want the growth, %s", p, 8*PauseBase)
	}
	if p, err := ACMEPauseOf(ctx, db, "WEB.example.com"); err != nil || p == nil || p.Failures != 4 {
		t.Errorf("ACMEPauseOf = %+v, %v", p, err)
	}
	if list, err := ListACMEPauses(ctx, db); err != nil || len(list) != 1 {
		t.Errorf("ListACMEPauses = %v, %v", list, err)
	}
	if _, err := RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "web.example.com", Success: true}); err != nil {
		t.Fatal(err)
	}
	if p, _ := ACMEPauseOf(ctx, db, "web.example.com"); p != nil {
		t.Errorf("pause after a success = %+v, want none", p)
	}
	for range 20 {
		fail(time.Time{})
	}
	if p, _ := ACMEPauseOf(ctx, db, "web.example.com"); p == nil || !near(p.Until, PauseMax) {
		t.Errorf("many failures = %+v, want the maximum %s", p, PauseMax)
	}
	if err := ClearACMEPause(ctx, db, "web.example.com"); err != nil {
		t.Fatal(err)
	}
	if p, _ := ACMEPauseOf(ctx, db, "web.example.com"); p != nil {
		t.Errorf("pause after a clear = %+v, want none", p)
	}
}

// TestOrdersAndCertificateHistory makes sure that an order shows until its result, that an old
// row of a stopped replica does not show, that the history ignores a repeat, and that Prune
// removes old rows.
func TestOrdersAndCertificateHistory(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if err := StartOrder(ctx, db, "A.example.com", false); err != nil {
		t.Fatal(err)
	}
	if err := StartOrder(ctx, db, "old.example.com", true); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE acme_orders SET started = now() - interval '1 hour' WHERE dns_name = 'old.example.com'"); err != nil {
		t.Fatal(err)
	}
	orders, err := ListOrders(ctx, db)
	if err != nil || len(orders) != 1 || orders[0].DNSName != "a.example.com" {
		t.Fatalf("ListOrders = %v, %v, want only a.example.com", orders, err)
	}
	if _, err = RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "a.example.com", Error: "dns"}); err != nil {
		t.Fatal(err)
	}
	if orders, err = ListOrders(ctx, db); err != nil || len(orders) != 0 {
		t.Fatalf("ListOrders after the result = %v, %v, want none", orders, err)
	}

	c := CertificateRecord{DNSName: "a.example.com", SHA256: "AA", Info: []byte(`{"serial":"1"}`)}
	for range 2 {
		if err = RecordCertificate(ctx, db, c); err != nil {
			t.Fatal(err)
		}
	}
	history, err := ListCertificateHistory(ctx, db)
	if err != nil || len(history) != 1 || history[0].SHA256 != "AA" {
		t.Fatalf("history = %v, %v, want one certificate", history, err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE certificate_history SET obtained = now() - interval '2 days'"); err != nil {
		t.Fatal(err)
	}
	if _, err = Prune(ctx, db, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if history, err = ListCertificateHistory(ctx, db); err != nil || len(history) != 0 {
		t.Fatalf("history after Prune = %v, %v, want none", history, err)
	}
}
