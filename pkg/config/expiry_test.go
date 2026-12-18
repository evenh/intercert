package config

import (
	"testing"
	"time"
)

func TestExpiryEndOfDay(t *testing.T) {
	t.Parallel()
	got, err := ExpiryEndOfDay("2027-01-31")
	if want := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC).Unix(); err != nil || got != want {
		t.Errorf("ExpiryEndOfDay(2027-01-31) = %d, %v, want %d", got, err, want)
	}
	if _, err = ExpiryEndOfDay("31-01-2027"); err == nil {
		t.Error("ExpiryEndOfDay with a wrong format gave no error")
	}
}
