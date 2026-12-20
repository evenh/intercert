package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evenh/intercert/pkg/client"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// selfSignedFiles writes a certificate for localhost and its key to dir. The client trusts the
// certificate as its CA.
func selfSignedFiles(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	if err = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// freePort returns a TCP port that nobody uses now.
func freePort(t *testing.T) int {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert // A TCP listener has a TCP address.
}

// waitFor calls ok each 100 ms until it returns true or the time ends.
func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("after %s: %s", limit, what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// leafSerial returns the serial number of the certificate in the PEM file, or "" if the file is
// not there yet.
func leafSerial(certFile, keyFile string) string {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return ""
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return ""
	}
	return leaf.SerialNumber.String()
}

// fullStackServer is a running server and what a client needs to connect to it.
type fullStackServer struct {
	issuer        *IssuerService
	done          chan error // Gets the result of run.
	port          int
	tlsCert       string // The server certificate. The client trusts it.
	enrollmentKey string
}

// startFullStackServer runs the server with a database policy that approves a machine with a
// valid enrollment key. It returns when the server listens.
func startFullStackServer(ctx context.Context, t *testing.T, dir string, ca *pebbleCA) *fullStackServer {
	t.Helper()
	db, dbURL := storetest.OpenDBURL(t)
	t.Setenv("DO_AUTH_TOKEN", "unused")
	tlsCert, tlsKey := selfSignedFiles(t, dir)
	key, hash := identity.NewEnrollmentKey()
	if err := store.AddEnrollmentKey(ctx, db, store.EnrollmentKey{Name: "e2e", SHA256: hash, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPolicyDefaults(ctx, db, config.ActionAllow, config.ActionDeny); err != nil {
		t.Fatal(err)
	}
	encryptionKey := filepath.Join(dir, "encryption.key")
	if err := os.WriteFile(encryptionKey, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &fullStackServer{done: make(chan error, 1), port: freePort(t), tlsCert: tlsCert, enrollmentKey: key}
	cfg := &config.ServerConfig{
		Port: srv.port, HTTPAddr: "127.0.0.1:0", HistoryRetention: 90 * 24 * time.Hour, Domains: []string{"example.com"},
		DNSProvider: "digitalocean", DatabaseURL: dbURL, DatabaseMaxConns: 10, EncryptionKeyFile: encryptionKey,
		ExpiryCheckAt: time.Hour, TLSCertFile: tlsCert, TLSKeyFile: tlsKey, IdentityLifetime: time.Hour,
	}
	issuer := make(chan *IssuerService, 1)
	go func() {
		srv.done <- run(ctx, cfg, "test", slog.New(slog.DiscardHandler), func(s *IssuerService) {
			ca.use(t, s.magic, "")
			s.magic.DisableARI = true
			issuer <- s
		})
	}()
	select {
	case srv.issuer = <-issuer:
	case err := <-srv.done:
		t.Fatalf("the server stopped: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the server did not start")
	}
	waitFor(t, 30*time.Second, "the server does not listen", func() bool {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port)))
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})
	return srv
}

// TestPebbleFullStack runs the real server and the real client against Pebble. The machine
// enrolls with a key, the server approves it, the client writes the files and runs its hook, and
// after a renewal on the server the client writes the new files and runs the hook again.
func TestPebbleFullStack(t *testing.T) { //nolint:paralleltest // The server sets a global of CertMagic.
	ca := newPebbleCA(t, "")
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := startFullStackServer(ctx, t, dir, ca)
	svc, serverDone, port, tlsCert, key := srv.issuer, srv.done, srv.port, srv.tlsCert, srv.enrollmentKey
	logger := slog.New(slog.DiscardHandler)

	// The client.
	const name = "full.example.com"
	keyFile := filepath.Join(dir, "enrollment.key")
	certFile, privFile, hookFile := filepath.Join(dir, "out.pem"), filepath.Join(dir, "out.key"), filepath.Join(dir, "hook.log")
	if err := os.WriteFile(keyFile, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	clientCfg := &config.ClientConfig{
		Server: net.JoinHostPort("localhost", strconv.Itoa(port)), Storage: filepath.Join(dir, "client"), EnrollmentKeyFile: keyFile,
		ServerCAFile: tlsCert, RetryPeriod: time.Second,
		Certificates: []config.Certificate{{
			Name:    name,
			Outputs: []map[string]any{{"type": "pem", "cert": certFile, "key": privFile}},
			Hooks:   []config.Hook{{Command: []string{"sh", "-c", "echo run >> " + hookFile}}},
		}},
	}
	clientDone := make(chan error, 1)
	go func() { clientDone <- client.Run(ctx, clientCfg, "test", logger) }()

	hookRuns := func() int {
		data, _ := os.ReadFile(hookFile)
		return strings.Count(string(data), "run")
	}
	waitFor(t, 90*time.Second, "the client did not write the certificate and run the hook", func() bool {
		return leafSerial(certFile, privFile) != "" && hookRuns() == 1
	})
	first := leafSerial(certFile, privFile)

	if err := svc.renewCertificate(ctx, name); err != nil {
		t.Fatalf("renew %s: %v", name, err)
	}
	waitFor(t, 90*time.Second, "the client did not get the renewed certificate", func() bool {
		serial := leafSerial(certFile, privFile)
		return serial != "" && serial != first && hookRuns() == 2
	})

	cancel()
	for _, done := range []chan error{clientDone, serverDone} {
		select {
		case err := <-done:
			if err != nil && !strings.Contains(err.Error(), "context canceled") {
				t.Errorf("stop: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("a program did not stop")
		}
	}
}
