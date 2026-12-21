package server

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestReadyzGives503WhileDraining makes sure that the HTTP listener still runs during the shutdown
// delay, and that /readyz gives 503 in that time.
func TestReadyzGives503WhileDraining(t *testing.T) {
	_, dbURL := storetest.OpenDBURL(t)
	t.Setenv("DO_AUTH_TOKEN", "unused")
	dir := t.TempDir()
	tlsCert, tlsKey := selfSignedFiles(t, dir)
	encryptionKey := filepath.Join(dir, "encryption.key")
	if err := os.WriteFile(encryptionKey, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	httpAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	const delay = 3 * time.Second
	cfg := &config.ServerConfig{
		Port: freePort(t), HTTPAddr: httpAddr, HistoryRetention: 90 * 24 * time.Hour, Domains: []string{"example.com"},
		DNSProvider: "digitalocean", DatabaseURL: dbURL, DatabaseMaxConns: 10, EncryptionKeyFile: encryptionKey,
		ExpiryCheckAt: time.Hour, TLSCertFile: tlsCert, TLSKeyFile: tlsKey, IdentityLifetime: time.Hour, ShutdownDelay: delay,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, "test", slog.New(slog.DiscardHandler), nil) }()

	readyz := func() int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+httpAddr+"/readyz", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	waitFor(t, 30*time.Second, "/readyz did not give 200", func() bool { return readyz() == http.StatusOK })
	cancel()
	start := time.Now()
	waitFor(t, delay, "/readyz did not give 503 during the shutdown delay", func() bool { return readyz() == http.StatusServiceUnavailable })
	if time.Since(start) >= delay {
		t.Errorf("/readyz gave 503 only after the delay")
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the server did not stop")
	}
}
