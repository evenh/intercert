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
	var claimed time.Time // The last claim that succeeded.
	claim := func() bool {
		t.Helper()
		at, _, err := ClaimRenewal(ctx, db, "a.example.com", time.Hour, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !at.IsZero() {
			claimed = at
		}
		return !at.IsZero()
	}
	if !claim() {
		t.Fatal("first claim failed")
	}
	stale := claimed
	if claim() {
		t.Error("second claim succeeded while the lease is valid")
	}
	if _, err := db.ExecContext(ctx, "UPDATE renew_claims SET lease = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Error("claim failed after the lease ended")
	}
	// The holder whose lease ended must not change the new claim.
	if err := ReleaseRenewal(ctx, db, "a.example.com", stale); err != nil {
		t.Fatal(err)
	}
	if err := FinishRenewal(ctx, db, "a.example.com", stale); err != nil {
		t.Fatal(err)
	}
	if claim() {
		t.Error("a holder whose lease ended removed or finished the claim of another replica")
	}
	if err := ExtendRenewal(ctx, db, "a.example.com", claimed, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := FinishRenewal(ctx, db, "a.example.com", claimed); err != nil {
		t.Fatal(err)
	}
	if claim() {
		t.Error("claim succeeded in the interval after a finished renewal")
	}
	at, wait, err := ClaimRenewal(ctx, db, "a.example.com", time.Hour, time.Minute)
	if err != nil || !at.IsZero() || wait < 59*time.Minute {
		t.Errorf("claim = %v, wait = %v, err = %v, want a wait of about one hour", at, wait, err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE renew_claims SET claimed = now() - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Error("claim failed after the interval")
	}
	if err = ReleaseRenewal(ctx, db, "a.example.com", claimed); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Error("claim failed after a release")
	}
}
