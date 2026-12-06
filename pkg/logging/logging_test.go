package logging

import (
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func TestConfigureLogging(t *testing.T) {
	for _, debug := range []bool{false, true} {
		name := "info"
		if debug {
			name = "debug"
		}
		t.Run(name, func(t *testing.T) {
			previousStdout, previousLogger, previousWriter := os.Stdout, slog.Default(), log.Writer()
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			defer func() {
				os.Stdout = previousStdout
				slog.SetDefault(previousLogger)
				log.SetOutput(previousWriter)
			}()
			os.Stdout = writer
			logger := ConfigureLogging(debug)
			logger.Debug("debug")
			slog.Info("application", "enabled", true)
			log.Print("legacy")
			writer.Close()
			data, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			want := 2
			if debug {
				want++
			}
			if len(lines) != want {
				t.Fatalf("got %d records, want %d: %s", len(lines), want, data)
			}
			for i, line := range lines {
				var record map[string]any
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatal(err)
				}
				if record["time"] == nil || record["level"] == nil || record["msg"] == nil {
					t.Errorf("incomplete log record: %s", line)
				}
				if i == len(lines)-1 && record["msg"] != "legacy" {
					t.Errorf("legacy logging was not redirected: %s", line)
				}
			}
		})
	}
}
