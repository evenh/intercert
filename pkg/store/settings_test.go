package store

import (
	"testing"
	"time"
)

// TestSettings makes sure that a missing value has its default and that a saved value comes back.
func TestSettings(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	got, err := LoadSettings(ctx, db)
	if err != nil || got.ReconcileInterval != DefaultReconcileInterval {
		t.Fatalf("LoadSettings = %+v, %v, want the default", got, err)
	}
	for _, want := range []time.Duration{15 * time.Minute, 2 * time.Hour} { // The second save updates the row.
		if err = SaveSettings(ctx, db, Settings{ReconcileInterval: want}); err != nil {
			t.Fatal(err)
		}
		if got, err = LoadSettings(ctx, db); err != nil || got.ReconcileInterval != want {
			t.Fatalf("LoadSettings = %+v, %v, want %v", got, err, want)
		}
	}
}
