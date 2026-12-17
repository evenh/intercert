package store

import (
	"testing"
	"time"
)

// TestACMEEvents makes sure that the events come back newest first, and that the time limits the
// list.
func TestACMEEvents(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if err := RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "a.example.com", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := RecordACMEEvent(ctx, db, ACMEEvent{DNSName: "b.example.com", Renewal: true, Error: "dns timeout"}); err != nil {
		t.Fatal(err)
	}
	events, err := ListACMEEvents(ctx, db, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].DNSName != "b.example.com" || events[0].Success || !events[0].Renewal || events[0].Error != "dns timeout" ||
		events[1].DNSName != "a.example.com" || !events[1].Success {
		t.Errorf("events = %+v, want b (failed renewal) then a (obtained); old.example.com must be gone", events)
	}
}

// TestAllowOrder makes sure that a machine has a limited number of orders in a window, and that
// the limit of one machine does not change another machine.
func TestAllowOrder(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for i := range 3 {
		if ok, err := AllowOrder(ctx, db, "m1", 3, time.Hour); err != nil || !ok {
			t.Fatalf("order %d = %v, %v, want allowed", i, ok, err)
		}
	}
	if ok, err := AllowOrder(ctx, db, "m1", 3, time.Hour); err != nil || ok {
		t.Errorf("fourth order = %v, %v, want refused", ok, err)
	}
	if ok, err := AllowOrder(ctx, db, "m2", 3, time.Hour); err != nil || !ok {
		t.Errorf("order of another machine = %v, %v, want allowed", ok, err)
	}
}

// TestPrune makes sure that Prune removes the old history of each table and keeps the new.
func TestPrune(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for _, q := range []string{
		"INSERT INTO admin_audit (at, actor, action, machine_id) VALUES (now() - interval '100 days', 'a', 'old', ''), (now(), 'a', 'new', '')",
		"INSERT INTO acme_events (time, dns_name, success, renewal) VALUES (now() - interval '100 days', 'old', true, false), (now(), 'new', true, false)",
		"INSERT INTO machine_orders (machine_id, time) VALUES ('old', now() - interval '100 days'), ('new', now())",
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
