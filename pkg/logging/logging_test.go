package logging

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNewLogger(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		debug   bool
		records int
	}{
		{name: "info", debug: false, records: 1},
		{name: "debug", debug: true, records: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			logger := NewLogger(&out, tc.debug)
			logger.Debug("debug")
			logger.Info("application", "enabled", true)

			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != tc.records {
				t.Fatalf("got %d records, want %d: %s", len(lines), tc.records, out.String())
			}
			for _, line := range lines {
				var record map[string]any
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatal(err)
				}
				if record["time"] == nil || record["level"] == nil || record["msg"] == nil {
					t.Errorf("incomplete log record: %s", line)
				}
			}
		})
	}
}
