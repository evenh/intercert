package store

import (
	"testing"
	"time"
)

// TestACMEEvents makes sure that the events come back newest first, that the time limits the
// list, and that a new event removes an event older than the retention.
func TestACMEEvents(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx,
		"INSERT INTO acme_events (time, dns_name, success, renewal) VALUES (now() - interval '31 days', 'old.example.com', true, false)"); err != nil {
		t.Fatal(err)
	}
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
	if all, _ := ListACMEEvents(ctx, db, time.Time{}); len(all) != 2 {
		t.Errorf("all events = %d, want 2: the retention removes the old event", len(all))
	}
}
