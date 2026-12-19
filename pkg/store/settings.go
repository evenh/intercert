package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// The limits and the default of the reconcile interval.
const (
	DefaultReconcileInterval = time.Hour
	MinReconcileInterval     = 5 * time.Minute
	MaxReconcileInterval     = 24 * time.Hour

	reconcileKey = "reconcile_interval_seconds"
)

// Settings are the values that an administrator changes at run time.
type Settings struct {
	// ReconcileInterval is the time between two reconciles of a client.
	ReconcileInterval time.Duration
}

// LoadSettings returns the settings. A value that is not in the database has its default.
func LoadSettings(ctx context.Context, db Querier) (Settings, error) {
	s := Settings{ReconcileInterval: DefaultReconcileInterval}
	var value string
	err := db.QueryRowContext(ctx, "SELECT setting_value FROM settings WHERE setting_key = $1", reconcileKey).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("read the settings: %w", err)
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return Settings{}, fmt.Errorf("read the setting %s: %w", reconcileKey, err)
	}
	s.ReconcileInterval = time.Duration(seconds) * time.Second
	return s, nil
}

// SaveSettings writes the settings. The caller must validate the values.
func SaveSettings(ctx context.Context, db Execer, s Settings) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO settings (setting_key, setting_value) VALUES ($1, $2)
		ON CONFLICT (setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated = now()`,
		reconcileKey, strconv.FormatInt(int64(s.ReconcileInterval/time.Second), 10))
	if err != nil {
		return fmt.Errorf("write the settings: %w", err)
	}
	return nil
}
