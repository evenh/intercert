package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"go.uber.org/zap"
)

func TestCertMagicLogger(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil)).With("component", "issuer")
	parent := CertMagicLogger(logger).Named("certmagic")
	child := parent.With(zap.String("dns_name", "example.com"), zap.String("cache", "0x422b2209a200"))
	child.Debug("filtered")
	child.Warn(
		"issuance failed",
		zap.Error(errors.New("unavailable")),
		zap.Strings("names", []string{"example.com"}),
		zap.Int("attempts", 2),
	)
	parent.Info("parent")

	decoder := json.NewDecoder(&output)
	var record map[string]any
	if err := decoder.Decode(&record); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"component": "issuer", "logger": "certmagic", "dns_name": "example.com",
		"level": "WARN", "msg": "issuance failed", "error": "unavailable", "attempts": float64(2),
	} {
		if record[key] != want {
			t.Errorf("%s = %v, want %v", key, record[key], want)
		}
	}
	if names, ok := record["names"].([]any); !ok || len(names) != 1 || names[0] != "example.com" {
		t.Errorf("names = %v", record["names"])
	}
	if _, ok := record["cache"]; ok {
		t.Error("the cache address is in the record")
	}
	if _, ok := record["time"].(string); !ok {
		t.Error("missing timestamp")
	}
	record = nil
	if err := decoder.Decode(&record); err != nil {
		t.Fatal(err)
	}
	if record["msg"] != "parent" || record["dns_name"] != nil {
		t.Errorf("child fields leaked into parent: %v", record)
	}
	if decoder.More() {
		t.Error("unexpected extra log records")
	}
}
