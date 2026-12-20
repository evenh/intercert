package store

import (
	"testing"
	"time"
)

// TestClaimNotification makes sure that only one caller claims a subject in a period, that a
// release or a new period allows a new claim, and that Prune removes old claims.
func TestClaimNotification(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	claim := func(kind, subject string, period time.Duration) bool {
		t.Helper()
		ok, err := ClaimNotification(ctx, db, kind, subject, period)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !claim(NotifyExpiring, "a.example.com", time.Hour) {
		t.Fatal("the first claim failed")
	}
	if claim(NotifyExpiring, "a.example.com", time.Hour) {
		t.Error("a second claim in the period worked")
	}
	if !claim(NotifyExpiring, "b.example.com", time.Hour) || !claim(NotifyOrderFailed, "a.example.com", time.Hour) {
		t.Error("another subject or kind must have its own claim")
	}
	if err := ReleaseNotification(ctx, db, NotifyExpiring, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	if !claim(NotifyExpiring, "a.example.com", time.Hour) {
		t.Error("a claim after a release failed")
	}
	if !claim(NotifyExpiring, "a.example.com", 0) {
		t.Error("a claim after the period failed")
	}
	if _, err := db.ExecContext(ctx, "UPDATE notifications SET sent_at = now() - interval '100 days' WHERE subject = 'b.example.com'"); err != nil {
		t.Fatal(err)
	}
	if _, err := Prune(ctx, db, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM notifications WHERE subject = 'b.example.com'").Scan(&n); err != nil || n != 0 {
		t.Errorf("old claims after Prune = %d, %v, want 0", n, err)
	}
}
