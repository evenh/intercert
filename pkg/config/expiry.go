package config

import "time"

// ExpiryEndOfDay returns the end of the date, for example "2027-01-31", as Unix seconds in UTC.
// An enrollment key with this expiry is valid on the whole day. The CLI and the web UI use the
// same time zone, so a date gives the same instant in both.
func ExpiryEndOfDay(date string) (int64, error) {
	t, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return 0, err
	}
	return t.AddDate(0, 0, 1).Unix(), nil
}
