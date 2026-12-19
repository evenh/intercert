package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

const testEnrollmentKey = "test-enrollment-key"

// testPolicy returns a policy without rules: a key approves a machine, and a machine without a
// key waits for an administrator.
func testPolicy(db *sql.DB) *policy {
	return &policy{
		Keys: []config.EnrollmentKey{
			{Name: "ansible", SHA256: identity.HashEnrollmentKey(testEnrollmentKey)},
			{Name: "old", SHA256: identity.HashEnrollmentKey("old-key"), Expires: time.Now().Add(-time.Hour)},
		},
		DefaultWithKey: config.ActionAllow,
		allowlist:      newAllowlist(nil, slog.New(slog.DiscardHandler)),
		db:             db,
	}
}

// addTestKeys stores the keys of testPolicy, so that an enrollment can count a use.
func addTestKeys(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, k := range testPolicy(nil).Keys {
		if err := store.AddEnrollmentKey(t.Context(), db, store.EnrollmentKey{EnrollmentKey: k, CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
	}
}

func withEnrollmentKey(ctx context.Context, key string) context.Context {
	return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+key))
}

func newCSR(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "web1"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestEnrollmentKey(t *testing.T) {
	t.Parallel()
	s := &EnrollmentService{policy: testPolicy(nil)}
	tests := []struct {
		name    string
		ctx     context.Context //nolint:containedctx // Each case has its own metadata.
		want    string
		wantErr bool
	}{
		{"no key", t.Context(), "", false},
		{"known key", withEnrollmentKey(t.Context(), testEnrollmentKey), "ansible", false},
		{"unknown key", withEnrollmentKey(t.Context(), "wrong"), "", true},
		{"expired key", withEnrollmentKey(t.Context(), "old-key"), "", true},
		{"not a bearer value", metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", testEnrollmentKey)), "", true},
	}
	for _, tt := range tests {
		got, err := s.policy.enrollmentKey(tt.ctx, time.Now())
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("%s: enrollmentKey = %q, %v, want %q, error %v", tt.name, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestEnroll(t *testing.T) {
	t.Parallel()
	ca := testCA(t)
	const lifetime = 24 * time.Hour
	db := storetest.OpenDB(t)
	addTestKeys(t, db)
	s := NewEnrollmentService(db, ca, testPolicy(db), lifetime, slog.New(slog.DiscardHandler))
	ctx := t.Context()
	key := newKey(t)
	req := &api.EnrollRequest{Csr: newCSR(t, key), Hostname: "web1.example.com"}

	// Without a key, the machine is pending and gets no certificate.
	res, err := s.Enroll(ctx, req)
	if err != nil || res.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_PENDING ||
		res.GetEnrollment().GetIdentityCertificate() != nil {
		t.Fatalf("Enroll without a key = %v, %v, want pending without a certificate", res, err)
	}
	wantID, _ := identity.MachineID(key.Public())
	if res.GetEnrollment().GetMachineId() != wantID {
		t.Fatalf("machine ID = %s, want %s", res.GetEnrollment().GetMachineId(), wantID)
	}
	if got, getErr := s.GetEnrollment(ctx, &api.GetEnrollmentRequest{MachineId: wantID}); getErr != nil ||
		got.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_PENDING {
		t.Fatalf("GetEnrollment = %v, %v, want pending", got, getErr)
	}

	// The same machine with a valid key becomes approved.
	res, err = s.Enroll(withEnrollmentKey(ctx, testEnrollmentKey), req)
	if err != nil || res.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		t.Fatalf("Enroll with a key = %v, %v, want approved", res, err)
	}
	cert, err := x509.ParseCertificate(res.GetEnrollment().GetIdentityCertificate())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cert.Verify(x509.VerifyOptions{
		Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("the identity certificate does not verify: %v", err)
	}
	if cert.Subject.CommonName != "web1.example.com" {
		t.Errorf("CommonName = %q", cert.Subject.CommonName)
	}
	if got := time.Until(cert.NotAfter).Round(time.Hour); got != lifetime {
		t.Errorf("the identity certificate is valid for %v, want %v", got, lifetime)
	}

	// RenewIdentity signs the key of the authenticated machine.
	m, err := store.LookupMachine(ctx, s.db, wantID)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := s.RenewIdentity(context.WithValue(ctx, machineKey{}, m), &api.RenewIdentityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if renewedCert, parseErr := x509.ParseCertificate(renewed.GetIdentityCertificate()); parseErr != nil ||
		!renewedCert.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Fatalf("RenewIdentity gave a certificate for another key: %v", parseErr)
	}
}

func TestEnrollRefusesBadRequests(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	s := NewEnrollmentService(db, testCA(t), testPolicy(db), time.Hour, slog.New(slog.DiscardHandler))
	ctx := t.Context()
	csr := newCSR(t, newKey(t))
	broken := append([]byte{}, csr...)
	broken[len(broken)-1] ^= 0xff // breaks the signature

	tests := []struct {
		name string
		ctx  context.Context //nolint:containedctx // Each case has its own metadata.
		req  *api.EnrollRequest
		want codes.Code
	}{
		{"not a CSR", ctx, &api.EnrollRequest{Csr: []byte("x"), Hostname: "h"}, codes.InvalidArgument},
		{"bad signature", ctx, &api.EnrollRequest{Csr: broken, Hostname: "h"}, codes.InvalidArgument},
		{"no hostname", ctx, &api.EnrollRequest{Csr: csr}, codes.InvalidArgument},
		{"empty DNS name", ctx, &api.EnrollRequest{Csr: csr, Hostname: "h", DnsNames: []string{""}},
			codes.InvalidArgument},
		{"too many DNS names", ctx, &api.EnrollRequest{
			Csr: csr, Hostname: "h", DnsNames: make([]string, maxEnrollNames+1),
		}, codes.InvalidArgument},
		{"unknown key", withEnrollmentKey(ctx, "wrong"), &api.EnrollRequest{Csr: csr, Hostname: "h"},
			codes.Unauthenticated},
	}
	for _, tt := range tests {
		if _, err := s.Enroll(tt.ctx, tt.req); status.Code(err) != tt.want {
			t.Errorf("%s: Enroll error = %v, want code %v", tt.name, err, tt.want)
		}
	}
	if _, err := s.GetEnrollment(
		ctx,
		&api.GetEnrollmentRequest{MachineId: "unknown"},
	); status.Code(
		err,
	) != codes.NotFound {
		t.Errorf("GetEnrollment(unknown) error = %v, want NotFound", err)
	}
	if _, err := s.RenewIdentity(ctx, &api.RenewIdentityRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("RenewIdentity without a machine = %v, want Unauthenticated", err)
	}
}

// TestEnrollOverTLS makes sure that a new machine enrolls without a client certificate and then
// uses the API with its identity certificate.
func TestEnrollOverTLS(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	addTestKeys(t, db)
	ca := testCA(t)
	logger := slog.New(slog.DiscardHandler)
	certPEM, keyPEM := newServerCertPEM(t, 1)
	serverCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	auth := newAuthenticator(func(ctx context.Context, id, ip string) (store.Machine, error) {
		return store.SeenMachine(ctx, db, id, ip)
	}, logger)
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serverCert, nil }
	var auditJSON syncBuffer
	s := newGRPCServer(
		serverTLSConfig(getCert, ca),
		newGRPCMetrics(prometheus.NewRegistry()),
		newAuditLog(slog.New(slog.NewJSONHandler(&auditJSON, nil))),
		auth,
		&IssuerService{renewals: &renewalSubscriptions{}, db: db, logger: logger, policy: testPolicy(db)},
		NewEnrollmentService(db, ca, testPolicy(db), time.Hour, logger),
		newTestAdmin(db, logger),
		logger,
	)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, s, ln, time.Second) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	connect := func(certs ...tls.Certificate) *grpc.ClientConn {
		c := identity.TLSConfig()
		c.RootCAs, c.Certificates = roots, certs
		conn, dialErr := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(c)))
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	key := newKey(t)
	enrollCtx := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+testEnrollmentKey)
	res, err := api.NewEnrollmentServiceClient(connect()).
		Enroll(enrollCtx, &api.EnrollRequest{Csr: newCSR(t, key), Hostname: "web1"})
	if err != nil || res.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		t.Fatalf("Enroll = %v, %v, want approved", res, err)
	}

	conn := connect(
		tls.Certificate{Certificate: [][]byte{res.GetEnrollment().GetIdentityCertificate()}, PrivateKey: key},
	)
	if _, err = api.NewCertificateIssuerServiceClient(conn).Ping(t.Context(), &api.PingRequest{}); err != nil {
		t.Fatalf("Ping with the new identity: %v", err)
	}
	if _, err = api.NewEnrollmentServiceClient(conn).
		RenewIdentity(t.Context(), &api.RenewIdentityRequest{}); err != nil {
		t.Fatalf("RenewIdentity: %v", err)
	}

	// The audit log has one event for each call. Ping has none.
	var events []map[string]any
	for line := range strings.Lines(auditJSON.String()) {
		var e map[string]any
		if err = json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	if len(events) != 2 ||
		events[0]["method"] != "Enroll" || events[0]["machine_id"] != res.GetEnrollment().GetMachineId() ||
		events[0]["hostname"] != "web1" || events[0]["state"] != "ENROLLMENT_STATE_APPROVED" ||
		events[1]["method"] != "RenewIdentity" || events[1]["machine_id"] != res.GetEnrollment().GetMachineId() ||
		events[1]["code"] != "OK" || events[1]["log_type"] != "audit" || events[1]["ip"] != "127.0.0.1" {
		t.Fatalf("audit events = %v", events)
	}

	// The database knows the hostname, the address and the time of the last call.
	m, err := store.LookupMachine(t.Context(), db, res.GetEnrollment().GetMachineId())
	if err != nil {
		t.Fatal(err)
	}
	if m.Hostname != "web1" || m.LastIP != "127.0.0.1" || time.Since(m.LastSeen) > time.Minute {
		t.Fatalf("machine = %+v, want hostname web1, IP 127.0.0.1 and a recent LastSeen", m)
	}
}

// TestEnrollAppliesPolicy makes sure that Enroll refuses a machine that the policy denies, and
// records the names that wait for an administrator.
func TestEnrollAppliesPolicy(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	addTestKeys(t, db)
	p := testPolicy(db)
	p.Rules = []config.Rule{
		{Hostnames: []string{"lab-*"}, Action: config.ActionDeny},
		{Names: []string{"*.pci.example.com"}, Action: config.ActionManual},
	}
	s := NewEnrollmentService(db, testCA(t), p, time.Hour, slog.New(slog.DiscardHandler))
	ctx := withEnrollmentKey(t.Context(), testEnrollmentKey)

	_, err := s.Enroll(ctx, &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "lab-1"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Enroll of a denied hostname = %v, want PermissionDenied", err)
	}
	res, err := s.Enroll(ctx, &api.EnrollRequest{
		Csr: newCSR(t, newKey(t)), Hostname: "web1",
		DnsNames: []string{"web.example.com", "a.pci.example.com"},
	})
	if err != nil || res.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		t.Fatalf("Enroll = %v, %v, want approved", res, err)
	}
	names, err := store.ListNames(t.Context(), db)
	if err != nil || len(names) != 1 || names[0].DNSName != "a.pci.example.com" ||
		names[0].State != store.NamePending {
		t.Fatalf("names = %+v, %v, want only a.pci.example.com pending", names, err)
	}
	m, err := store.LookupMachine(t.Context(), db, res.GetEnrollment().GetMachineId())
	if err != nil || m.EnrollmentKey != "ansible" {
		t.Fatalf("machine = %+v, %v, want the enrollment key ansible", m, err)
	}
}

// syncBuffer is a [bytes.Buffer] that many goroutines can write.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestEnrollPendingLimit makes sure that a new machine cannot enroll when too many machines are
// pending, and that a known machine and a machine with a key still can.
func TestEnrollPendingLimit(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	addTestKeys(t, db)
	s := NewEnrollmentService(db, testCA(t), testPolicy(db), time.Hour, slog.New(slog.DiscardHandler))
	s.maxPending = 1
	ctx := t.Context()
	first := &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "web1"}
	if _, err := s.Enroll(ctx, first); err != nil {
		t.Fatalf("Enroll of the first machine = %v", err)
	}
	second := &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "web2"}
	if _, err := s.Enroll(ctx, second); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("Enroll at the limit = %v, want ResourceExhausted", err)
	}
	if _, err := s.Enroll(ctx, first); err != nil {
		t.Fatalf("Enroll of the known machine = %v", err)
	}
	if _, err := s.Enroll(withEnrollmentKey(ctx, testEnrollmentKey), second); err != nil {
		t.Fatalf("Enroll with a key at the limit = %v", err)
	}
}

// TestEnrollKeyUseLimit makes sure that a key with a use limit enrolls only that many new
// machines, that a repeated enrollment counts no use, and that the rules for the key still apply
// to a machine that enrolled with it.
func TestEnrollKeyUseLimit(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	k := store.EnrollmentKey{Name: "once", SHA256: identity.HashEnrollmentKey("once-key"), MaxUses: 1, CreatedBy: "test"}
	if err := store.AddEnrollmentKey(ctx, db, k); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPolicyDefaults(ctx, db, config.ActionAllow, config.ActionManual); err != nil {
		t.Fatal(err)
	}
	if err := store.InTx(ctx, db, func(tx *sql.Tx) error {
		_, err := store.AddPolicyRule(ctx, tx, store.PolicyRule{Rule: config.Rule{
			Names: []string{"*.example.com"}, Keys: []string{"once"}, Action: config.ActionAllow,
		}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p := testPolicy(db)
	p.load = func(ctx context.Context) (config.Policy, error) { return store.LoadPolicy(ctx, db) }
	s := NewEnrollmentService(db, testCA(t), p, time.Hour, slog.New(slog.DiscardHandler))
	once := withEnrollmentKey(ctx, "once-key")

	first := &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "web1"}
	res, err := s.Enroll(once, first)
	if err != nil || res.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		t.Fatalf("Enroll with the key = %v, %v, want approved", res, err)
	}
	if res, err = s.Enroll(once, first); err != nil || res.GetEnrollment().GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		t.Fatalf("a repeated Enroll of the machine = %v, %v, want approved", res, err)
	}
	_, unknownErr := s.Enroll(withEnrollmentKey(ctx, "wrong"), &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "web2"})
	_, err = s.Enroll(once, &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "web2"})
	if status.Code(err) != codes.Unauthenticated || err.Error() != unknownErr.Error() {
		t.Fatalf("Enroll of a second machine = %v, want the error of an unknown key: %v", err, unknownErr)
	}
	// A machine that enrolled without a key cannot take the used key.
	pending := &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: "web3"}
	if _, err = s.Enroll(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Enroll(once, pending); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Enroll of a known machine with the used key = %v, want Unauthenticated", err)
	}
	// The rule for the key still applies to the machine that enrolled with it.
	m, err := store.LookupMachine(ctx, db, res.GetEnrollment().GetMachineId())
	if err != nil {
		t.Fatal(err)
	}
	if ok, allowErr := p.allowed(ctx, m, "app.example.com", ""); !ok || allowErr != nil {
		t.Errorf("allowed for the machine of the used key = %v, %v, want true", ok, allowErr)
	}
}

// TestEnrollKeyUseLimitParallel makes sure that parallel enrollments of new machines with a
// one-time key enroll exactly one machine.
func TestEnrollKeyUseLimitParallel(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	k := store.EnrollmentKey{Name: "race", SHA256: identity.HashEnrollmentKey("race-key"), MaxUses: 1, CreatedBy: "test"}
	if err := store.AddEnrollmentKey(ctx, db, k); err != nil {
		t.Fatal(err)
	}
	p := testPolicy(db)
	p.load = func(ctx context.Context) (config.Policy, error) { return store.LoadPolicy(ctx, db) }
	s := NewEnrollmentService(db, testCA(t), p, time.Hour, slog.New(slog.DiscardHandler))
	var wg sync.WaitGroup
	var approved atomic.Int32
	for i := range 8 {
		req := &api.EnrollRequest{Csr: newCSR(t, newKey(t)), Hostname: fmt.Sprintf("race%d", i)}
		wg.Go(func() {
			_, err := s.Enroll(withEnrollmentKey(ctx, "race-key"), req)
			if err == nil {
				approved.Add(1)
			} else if status.Code(err) != codes.Unauthenticated {
				t.Errorf("parallel Enroll = %v", err)
			}
		})
	}
	wg.Wait()
	keys, err := store.ListEnrollmentKeys(ctx, db)
	if err != nil || len(keys) != 1 || keys[0].Uses != 1 {
		t.Fatalf("keys = %+v, %v, want one key with 1 use", keys, err)
	}
	if n := approved.Load(); n != 1 {
		t.Errorf("%d parallel enrollments passed, want 1", n)
	}
}
