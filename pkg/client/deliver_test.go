package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

// TestDeliverPEM makes sure that a delivery writes a pair with mode 0600, also for a wildcard
// name, and that an invalid response changes nothing.
func TestDeliverPEM(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{
		pemCertificate(dir, "Example.com", "example.com"), pemCertificate(dir, "*.example.com", "wildcard.example.com"),
	}})
	if got := d.names(); !slices.Equal(got, []string{"*.example.com", "example.com"}) {
		t.Fatalf("names = %v", got)
	}
	now := time.Now()
	original := testCertificate(t, now, now.Add(48*time.Hour))
	for _, name := range d.names() {
		if err := d.deliver(t.Context(), name, original); err != nil {
			t.Fatal(err)
		}
	}
	for _, base := range []string{"example.com", "wildcard.example.com"} {
		cert, key := filepath.Join(dir, base+".cer"), filepath.Join(dir, base+".key")
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			t.Fatalf("pair %s: %v", base, err)
		}
		if info, err := os.Stat(key); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("key file %s: %v, %v, want mode 0600", base, info, err)
		}
	}

	other := testCertificate(t, now, now.Add(72*time.Hour))
	bad := &api.IssueCertResponse{Certificate: other.GetCertificate(), PrivateKey: original.GetPrivateKey()}
	if err := d.deliver(t.Context(), "example.com", bad); err == nil {
		t.Fatal("deliver accepted a pair that does not match")
	}
	if err := d.deliver(t.Context(), "other.com", original); err == nil {
		t.Fatal("deliver accepted a name that is not in the configuration")
	}
	data, err := os.ReadFile(filepath.Join(dir, "example.com.cer"))
	if err != nil || string(data) != original.GetCertificate() {
		t.Fatalf("an invalid response changed the certificate: %v", err)
	}
}

// TestHooks makes sure that a hook runs once for each certificate, gets the environment, and
// runs again after a failure, also with a new delivery as after a restart.
func TestHooks(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the test hook is a shell command")
	}
	storage := t.TempDir()
	log := filepath.Join(storage, "hook.log")
	fail := filepath.Join(storage, "fail")
	cert := pemCertificate(storage, "example.com", "example.com")
	cert.Hooks = []config.Hook{{Command: []string{"sh", "-c",
		`test ! -e "$1" && echo "$INTERCERT_NAME $INTERCERT_THUMBPRINT $INTERCERT_CERT_PATH" >> "$2"`,
		"hook", fail, log}}}
	c := &config.ClientConfig{Storage: storage, Certificates: []config.Certificate{cert}}
	runs := func() []string {
		data, _ := os.ReadFile(log)
		return strings.Fields(string(data))
	}
	now := time.Now()
	first, second := testCertificate(t, now, now.Add(48*time.Hour)), testCertificate(t, now, now.Add(72*time.Hour))

	if err := os.WriteFile(fail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := newTestDelivery(t, c).deliver(t.Context(), "example.com", first); err == nil {
		t.Fatal("deliver did not report the failed hook")
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	d := newTestDelivery(t, c) // As after a restart.
	for range 2 {
		if err := d.deliver(t.Context(), "example.com", first); err != nil {
			t.Fatal(err)
		}
	}
	got := runs()
	if len(got) != 3 || got[0] != "example.com" || len(got[1]) != 40 ||
		got[2] != filepath.Join(storage, "example.com.cer") {
		t.Fatalf("hook runs = %v, want one run with the name, the thumbprint and the path", got)
	}
	if err := d.deliver(t.Context(), "example.com", second); err != nil {
		t.Fatal(err)
	}
	if len(runs()) != 6 {
		t.Fatalf("hook runs = %v, want a second run for the new certificate", runs())
	}
	// A changed hook runs for the same certificate.
	c.Certificates[0].Hooks = append(c.Certificates[0].Hooks, config.Hook{Command: []string{"sh", "-c", `echo second >> "$1"`, "hook", log}})
	if err := newTestDelivery(t, c).deliver(t.Context(), "example.com", second); err != nil {
		t.Fatal(err)
	}
	if all := runs(); len(all) != 10 || all[len(all)-1] != "second" {
		t.Fatalf("hook runs = %v, want both hooks to run again after a change of the hooks", all)
	}
	if got := testutil.ToFloat64(d.metrics.hooks.WithLabelValues("example.com", "ok")); got != 2 {
		t.Errorf("hook runs metric = %v, want 2", got)
	}
	if testutil.ToFloat64(d.metrics.lastSuccess) == 0 {
		t.Error("the last success metric is not set")
	}
}

func TestHookTimeout(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the test hook is a shell command")
	}
	cert := pemCertificate(t.TempDir(), "example.com", "example.com")
	cert.Hooks = []config.Hook{{Command: []string{"sleep", "10"}, Timeout: 50 * time.Millisecond}}
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{cert}})
	now := time.Now()
	start := time.Now()
	if err := d.deliver(t.Context(), "example.com", testCertificate(t, now, now.Add(time.Hour))); err == nil {
		t.Fatal("deliver did not report the timeout")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the client did not stop the hook at the timeout")
	}
}

func TestNewDeliveryRejectsBadConfiguration(t *testing.T) {
	t.Parallel()
	tests := map[string][]config.Certificate{
		"two entries":   {{Name: "a.example.com"}, {Name: "A.example.com"}},
		"unknown type":  {{Name: "a.example.com", Outputs: []map[string]any{{"type": "jks"}}}},
		"no type":       {{Name: "a.example.com", Outputs: []map[string]any{{"path": "a.pem"}}}},
		"unknown field": {{Name: "a.example.com", Outputs: []map[string]any{{"type": "pem-bundle", "pth": "a"}}}},
		"empty hook":    {{Name: "a.example.com", Hooks: []config.Hook{{}}}},
		"bad name":      {{Name: "../a"}},
		"one label":     {{Name: "example", Outputs: []map[string]any{{"type": "pem", "cert": "a.cer", "key": "a.key"}}}},
		"bad label":     {{Name: "a b.example.com", Outputs: []map[string]any{{"type": "pem", "cert": "a.cer", "key": "a.key"}}}},
		"wildcard last": {{Name: "a.*.com", Outputs: []map[string]any{{"type": "pem", "cert": "a.cer", "key": "a.key"}}}},
	}
	for name, certs := range tests {
		c := &config.ClientConfig{Storage: t.TempDir(), Certificates: certs}
		if _, err := newDelivery(c, newMetrics(prometheus.NewRegistry()), slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: newDelivery = nil error", name)
		}
	}
}

// pemCertificate returns the configuration of name with a pem output to dir/file.cer and
// dir/file.key.
func pemCertificate(dir, name, file string) config.Certificate {
	base := filepath.Join(dir, file)
	return config.Certificate{Name: name, Outputs: []map[string]any{
		{"type": "pem", "cert": base + ".cer", "key": base + ".key"},
	}}
}

// TestSettledStatus makes sure that the status after a delivery waits for a web server that
// shows the old certificate at first, and that a check that never matches ends after the waits.
func TestSettledStatus(t *testing.T) {
	t.Parallel()
	now := time.Now()
	oldCert := testCertificate(t, now, now.Add(24*time.Hour))
	newCert := testCertificate(t, now, now.Add(48*time.Hour))
	pairs := make([]tls.Certificate, 2)
	for i, c := range []*api.IssueCertResponse{oldCert, newCert} {
		pair, err := tls.X509KeyPair([]byte(c.GetCertificate()), []byte(c.GetPrivateKey()))
		if err != nil {
			t.Fatal(err)
		}
		pairs[i] = pair
	}
	var handshakes, oldFor atomic.Int32 // The listener shows the old certificate for oldFor handshakes.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if int(handshakes.Add(1)) <= int(oldFor.Load()) {
				return &pairs[0], nil
			}
			return &pairs[1], nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	cert := pemCertificate(t.TempDir(), "example.com", "example.com")
	cert.Check = ln.Addr().String()
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{cert}})
	d.settle = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	if err = d.deliver(t.Context(), "example.com", newCert); err != nil {
		t.Fatal(err)
	}

	oldFor.Store(2)
	st := d.settledStatus(t.Context(), "example.com")
	if st.GetServed().GetSha256() != st.GetDelivered().GetSha256() || handshakes.Load() != 3 {
		t.Errorf("after %d checks the served certificate is %s, want the delivered one after 3 checks",
			handshakes.Load(), st.GetServed().GetSha256())
	}

	handshakes.Store(0)
	oldFor.Store(100) // The web server never loads the new certificate.
	st = d.settledStatus(t.Context(), "example.com")
	if st.GetServed().GetSha256() == st.GetDelivered().GetSha256() || handshakes.Load() != 4 {
		t.Errorf("status = %v after %d checks, want the old certificate after 1 + 3 checks", st, handshakes.Load())
	}
}

func newTestDelivery(t *testing.T, c *config.ClientConfig) *delivery {
	t.Helper()
	d, err := newDelivery(c, newMetrics(prometheus.NewRegistry()), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func testCertificate(t *testing.T, now, expires time.Time) *api.IssueCertResponse {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: serial, DNSNames: []string{"example.com", "*.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: expires,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &api.IssueCertResponse{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey})),
	}
}

// emptyDelivery returns a delivery without names, for tests that only need the metrics.
func emptyDelivery() *delivery {
	return &delivery{metrics: newMetrics(prometheus.NewRegistry()), log: slog.New(slog.DiscardHandler)}
}

// TestStatus makes sure that the status has the delivered certificate and the certificate that
// the check address shows.
func TestStatus(t *testing.T) {
	t.Parallel()
	now := time.Now()
	served := testCertificate(t, now, now.Add(48*time.Hour))
	pair, err := tls.X509KeyPair([]byte(served.GetCertificate()), []byte(served.GetPrivateKey()))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	cert := pemCertificate(t.TempDir(), "example.com", "example.com")
	cert.Check = ln.Addr().String()
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{
		cert, pemCertificate(t.TempDir(), "other.example.com", "other.example.com"),
	}})

	st := d.status(t.Context(), "example.com")
	if st.GetDelivered() != nil || st.GetServed() == nil || st.GetCheckError() != "" {
		t.Fatalf("status before a delivery = %v, want the served certificate only", st)
	}
	if err = d.deliver(t.Context(), "example.com", served); err != nil {
		t.Fatal(err)
	}
	st = d.status(t.Context(), "example.com")
	if st.GetDelivered().GetSha256() != st.GetServed().GetSha256() || st.GetCheckAddress() != ln.Addr().String() {
		t.Errorf("status after the delivery = %v, want the same certificate delivered and served", st)
	}
	if st = d.status(t.Context(), "other.example.com"); st.GetCheckAddress() != "" || st.GetServed() != nil {
		t.Errorf("status without a check address = %v", st)
	}
	if st = d.status(t.Context(), "unknown.example.com"); st.GetCheckError() == "" {
		t.Errorf("status of an unknown name = %v, want an error", st)
	}
	if _, err = newDelivery(
		&config.ClientConfig{Certificates: []config.Certificate{{Name: "a.example.com", Check: "443"}}},
		newMetrics(prometheus.NewRegistry()),
		slog.New(slog.DiscardHandler),
	); err == nil {
		t.Error("newDelivery accepted a check address without a host")
	}
}

// TestBundleValidity makes sure that a certificate that is not yet valid is accepted, because the
// machine clock can be behind, and that an expired certificate is rejected.
func TestBundleValidity(t *testing.T) {
	t.Parallel()
	now := time.Now()
	if _, err := bundle("example.com", testCertificate(t, now.Add(2*time.Hour), now.Add(48*time.Hour))); err != nil {
		t.Errorf("bundle of a certificate with a future NotBefore: %v", err)
	}
	if _, err := bundle("example.com", testCertificate(t, now.Add(-48*time.Hour), now.Add(-time.Hour))); err == nil {
		t.Error("bundle of an expired certificate returned nil")
	}
}

// TestNewDeliveryNameLimit makes sure that the client accepts 100 names and rejects 101, and that
// it accepts a wildcard and a name with a final dot or capital letters.
func TestNewDeliveryNameLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certs := func(n int) []config.Certificate {
		var cc []config.Certificate
		for i := range n {
			cc = append(cc, pemCertificate(dir, fmt.Sprintf("h%d.example.com", i), fmt.Sprintf("h%d", i)))
		}
		return cc
	}
	m := newMetrics(prometheus.NewRegistry())
	logger := slog.New(slog.DiscardHandler)
	if _, err := newDelivery(&config.ClientConfig{Storage: dir, Certificates: certs(config.MaxNames)}, m, logger); err != nil {
		t.Errorf("%d names: %v", config.MaxNames, err)
	}
	if _, err := newDelivery(&config.ClientConfig{Storage: dir, Certificates: certs(config.MaxNames + 1)}, m, logger); err == nil {
		t.Errorf("%d names: no error", config.MaxNames+1)
	}
	d, err := newDelivery(&config.ClientConfig{Storage: dir, Certificates: []config.Certificate{
		pemCertificate(dir, "*.Example.com", "w"), pemCertificate(dir, "Web.example.com.", "x"),
	}}, m, logger)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.names(); !slices.Equal(got, []string{"*.example.com", "web.example.com"}) {
		t.Errorf("names = %v", got)
	}
}

// TestDeliverIgnoresOlderCertificate makes sure that a late response does not replace a newer
// certificate and does not run the hooks again.
func TestDeliverIgnoresOlderCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	marker := filepath.Join(dir, "hook-runs")
	cc := pemCertificate(dir, "example.com", "example.com")
	cc.Hooks = []config.Hook{{Command: []string{"sh", "-c", "echo run >> " + marker}}}
	if runtime.GOOS == "windows" {
		t.Skip("the hook needs sh")
	}
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{cc}})
	now := time.Now()
	older := testCertificate(t, now.Add(-2*time.Hour), now.Add(48*time.Hour))
	newer := testCertificate(t, now, now.Add(48*time.Hour))
	for _, res := range []*api.IssueCertResponse{newer, older} {
		if err := d.deliver(t.Context(), "example.com", res); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "example.com.cer"))
	if err != nil || string(data) != newer.GetCertificate() {
		t.Fatalf("the older certificate replaced the newer one: %v", err)
	}
	if runs, _ := os.ReadFile(marker); strings.Count(string(runs), "run") != 1 {
		t.Errorf("hook runs = %q, want one", runs)
	}
}
