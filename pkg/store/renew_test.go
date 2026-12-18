package store

import (
	"testing"
	"time"
)

// TestClaimRenewal makes sure that a claim blocks other replicas while it lives, that a stopped
// replica loses its claim when the lease ends, and that a finished renewal blocks the name until
// the interval ends.
func TestClaimRenewal(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	claim := func() bool {
		t.Helper()
		ok, _, err := ClaimRenewal(ctx, db, "a.example.com", time.Hour, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !claim() {
		t.Fatal("first claim failed")
	}
	if claim() {
		t.Error("second claim succeeded while the lease is valid")
	}
	if _, err := db.ExecContext(ctx, "UPDATE renew_claims SET lease = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Error("claim failed after the lease ended")
	}
	if err := ExtendRenewal(ctx, db, "a.example.com", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := FinishRenewal(ctx, db, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	if claim() {
		t.Error("claim succeeded in the interval after a finished renewal")
	}
	ok, wait, err := ClaimRenewal(ctx, db, "a.example.com", time.Hour, time.Minute)
	if err != nil || ok || wait < 59*time.Minute {
		t.Errorf("claim = %v, wait = %v, err = %v, want a wait of about one hour", ok, wait, err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE renew_claims SET claimed = now() - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Error("claim failed after the interval")
	}
	if err = ReleaseRenewal(ctx, db, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Error("claim failed after a release")
	}
}
