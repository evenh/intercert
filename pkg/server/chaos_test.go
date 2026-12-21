package server

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc/codes"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// fakeCA is a certmagic.Issuer that makes certificates without a network. It counts the orders
// of all replicas, so a test can make sure that concurrent requests make one order.
type fakeCA struct {
	key   *ecdsa.PrivateKey
	cert  *x509.Certificate
	delay time.Duration
	// lifetime is the validity of new certificates. If it is zero, the validity is 60 days.
	lifetime time.Duration
	orders   atomic.Int32
	fail     atomic.Bool
	serial   atomic.Int64
	// failRevoke makes Revoke fail without a record.
	failRevoke atomic.Bool

	mu      sync.Mutex
	revoked map[string]int // serial → reason
}

func newFakeCA(t *testing.T, delay time.Duration) *fakeCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCA{key: key, cert: cert, delay: delay}
}

func (f *fakeCA) IssuerKey() string { return "fake-ca" }

func (f *fakeCA) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	f.orders.Add(1)
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if f.fail.Load() {
		return nil, &fakeCAError{}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(f.serial.Add(1) + 100), DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(cmp.Or(f.lifetime, 60*24*time.Hour)),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.cert, csr.PublicKey, f.key)
	if err != nil {
		return nil, err
	}
	return &certmagic.IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// Revoke records the serial of the certificate with the reason.
func (f *fakeCA) Revoke(_ context.Context, cert certmagic.CertificateResource, reason int) error {
	if f.failRevoke.Load() {
		return errors.New("fake CA: cannot revoke")
	}
	block, _ := pem.Decode(cert.CertificatePEM)
	if block == nil {
		return errors.New("fake CA: the certificate is not PEM")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked == nil {
		f.revoked = map[string]int{}
	}
	f.revoked[parsed.SerialNumber.String()] = reason
	return nil
}

// revocations returns a copy of the revoked serials with their reasons.
func (f *fakeCA) revocations() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.revoked)
}

type fakeCAError struct{}

func (*fakeCAError) Error() string { return "fake CA: the order failed" }

// replica is one server process: its own cache, its own storage owner and its own issuer. The
// database and the CA are shared.
type replica struct {
	issuer  *IssuerService
	admin   *AdminService
	storage *store.PostgresStorage
}

func newReplicas(t *testing.T, db *sql.DB, ca *fakeCA, n int) []*replica {
	t.Helper()
	return newReplicasChecking(t, db, ca, n, time.Hour)
}

// newReplicasChecking returns replicas whose cache looks for certificates to renew each checkEvery.
func newReplicasChecking(t *testing.T, db *sql.DB, ca *fakeCA, n int, checkEvery time.Duration) []*replica {
	t.Helper()
	t.Setenv("DO_AUTH_TOKEN", "unused")
	key := make([]byte, 32)
	replicas := make([]*replica, n)
	for i := range replicas {
		logger := slog.New(slog.DiscardHandler)
		if os.Getenv("CHAOS_LOG") != "" { // Set it to see the log of the replicas.
			logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
		}
		storage, err := store.NewPostgresStorage(db, key, logger)
		if err != nil {
			t.Fatal(err)
		}
		issuer, err := NewIssuerService(&config.ServerConfig{
			DNSProvider: "digitalocean", Domains: []string{"example.com", "example.net", "example.org"}, ExpiryCheckAt: checkEvery,
		}, db, storage, "test", logger)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(issuer.cache.Stop)
		issuer.magic.Issuers = []certmagic.Issuer{ca}
		issuer.magic.DisableARI = true
		admin := NewAdminService(db, issuer.storedCertificate, issuer.checks, issuer.renewCertificate, logger)
		admin.revoke = issuer.revokeCertificate
		replicas[i] = &replica{issuer: issuer, storage: storage, admin: admin}
	}
	return replicas
}

// approvedMachines enrolls n approved machines and a rule that allows all names.
func approvedMachines(t *testing.T, db *sql.DB, n int) []store.Machine {
	t.Helper()
	ctx := t.Context()
	machines := make([]store.Machine, n)
	for i := range machines {
		m := store.Machine{ID: "m" + strconv.Itoa(i), Hostname: "host" + strconv.Itoa(i), State: store.MachineApproved, PublicKey: []byte{byte(i + 1)}}
		if _, err := store.EnrollMachine(ctx, db, m); err != nil {
			t.Fatal(err)
		}
		machines[i] = m
	}
	if err := store.InTx(ctx, db, func(tx *sql.Tx) error {
		_, err := store.AddPolicyRule(ctx, tx, store.PolicyRule{Rule: config.Rule{Action: config.ActionAllow}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return machines
}

// TestReplicasMakeOneOrder makes sure that many machines that ask for the same new names on
// many replicas at the same time cause one ACME order for each name, and that all machines get
// the same certificate.
func TestReplicasMakeOneOrder(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	// No t.Parallel: NewIssuerService sets a global of CertMagic, and the test sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 300*time.Millisecond)
	replicas := newReplicas(t, db, ca, 3)
	machines := approvedMachines(t, db, 24)
	names := []string{"a.example.com", "b.example.com", "c.example.com"}

	type result struct {
		name, cert string
		err        error
	}
	results := make(chan result, len(machines)*len(names))
	var wg sync.WaitGroup
	for i, m := range machines {
		for _, name := range names {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(withMachine(t.Context(), m), 30*time.Second)
				defer cancel()
				res, err := replicas[i%len(replicas)].issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: name})
				r := result{name: name, err: err}
				if err == nil {
					r.cert = res.GetCertificate()
				}
				results <- r
			})
		}
	}
	wg.Wait()
	close(results)
	certs := map[string]string{}
	for r := range results {
		if r.err != nil {
			t.Errorf("IssueCert(%s) = %v", r.name, r.err)
			continue
		}
		if prev, ok := certs[r.name]; ok && prev != r.cert {
			t.Errorf("%s: two machines got different certificates", r.name)
		}
		certs[r.name] = r.cert
	}
	if got := ca.orders.Load(); got != int32(len(names)) {
		t.Errorf("the CA got %d orders, want %d (one for each name)", got, len(names))
	}
}

// TestLeaderCancelDoesNotFailFollowers makes sure that one machine that stops waiting does not
// fail the other machines that wait for the same order.
func TestLeaderCancelDoesNotFailFollowers(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	// No t.Parallel: NewIssuerService sets a global of CertMagic, and the test sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 500*time.Millisecond)
	r := newReplicas(t, db, ca, 1)[0]
	machines := approvedMachines(t, db, 4)

	leaderCtx, cancelLeader := context.WithCancel(withMachine(t.Context(), machines[0]))
	var wg sync.WaitGroup
	errs := make([]error, len(machines))
	wg.Go(func() {
		_, errs[0] = r.issuer.IssueCert(leaderCtx, &api.IssueCertRequest{DnsName: "x.example.com"})
	})
	time.Sleep(100 * time.Millisecond) // The leader has the order now.
	for i := 1; i < len(machines); i++ {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(withMachine(t.Context(), machines[i]), 30*time.Second)
			defer cancel()
			_, errs[i] = r.issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: "x.example.com"})
		})
	}
	time.Sleep(100 * time.Millisecond)
	cancelLeader()
	wg.Wait()
	for i := 1; i < len(errs); i++ {
		if errs[i] != nil {
			t.Errorf("follower %d: %v, want success", i, errs[i])
		}
	}
	if got := ca.orders.Load(); got != 1 {
		t.Errorf("the CA got %d orders, want 1", got)
	}
}

// TestFailedOrderStopsOtherReplicas makes sure that after one failed order, the other replicas
// and the other machines do not start more orders for the name.
func TestFailedOrderStopsOtherReplicas(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	// No t.Parallel: NewIssuerService sets a global of CertMagic, and the test sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 200*time.Millisecond)
	ca.fail.Store(true)
	replicas := newReplicas(t, db, ca, 3)
	machines := approvedMachines(t, db, 9)

	var wg sync.WaitGroup
	for i, m := range machines {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(withMachine(t.Context(), m), 30*time.Second)
			defer cancel()
			if _, err := replicas[i%len(replicas)].issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: "f.example.com"}); err == nil {
				t.Errorf("machine %d got a certificate from a failing CA", i)
			}
		})
	}
	wg.Wait()
	if got := ca.orders.Load(); got != 1 {
		t.Errorf("the CA got %d orders for a failing name, want 1: the pause did not stop the other replicas", got)
	}
}

// TestRenewWhileRequested makes sure that forced renewals on all replicas and new requests for
// the same name together make no error and no corrupt certificate.
func TestRenewWhileRequested(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	// No t.Parallel: NewIssuerService sets a global of CertMagic, and the test sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 50*time.Millisecond)
	replicas := newReplicas(t, db, ca, 3)
	machines := approvedMachines(t, db, 12)
	const name = "r.example.com"
	if _, err := replicas[0].issuer.IssueCert(withMachine(t.Context(), machines[0]), &api.IssueCertRequest{DnsName: name}); err != nil {
		t.Fatal(err)
	}
	admin := withPrincipal(t.Context(), roleAdmin)
	var wg sync.WaitGroup
	for _, r := range replicas {
		wg.Go(func() {
			// Only one forced renewal in each hour succeeds. The others must fail with a clear code.
			if _, err := r.admin.RenewCertificate(admin, &api.RenewCertificateRequest{DnsName: name}); err != nil && wantCodeOf(err).String() != "ResourceExhausted" {
				t.Errorf("RenewCertificate: %v", err)
			}
		})
	}
	for i, m := range machines {
		wg.Go(func() {
			for range 5 {
				ctx, cancel := context.WithTimeout(withMachine(t.Context(), m), 30*time.Second)
				res, err := replicas[i%len(replicas)].issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: name})
				cancel()
				if err != nil {
					t.Errorf("IssueCert during a renewal: %v", err)
					return
				}
				if err = checkPair(res); err != nil {
					t.Errorf("IssueCert during a renewal: %v", err)
				}
			}
		})
	}
	wg.Wait()
}

// checkPair makes sure that the private key of the response belongs to its certificate.
func checkPair(res *api.IssueCertResponse) error {
	block, _ := pem.Decode([]byte(res.GetCertificate()))
	if block == nil {
		return errors.New("the certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse the certificate: %w", err)
	}
	keyBlock, _ := pem.Decode([]byte(res.GetPrivateKey()))
	if keyBlock == nil {
		return errors.New("the private key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse the private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("the private key is not ECDSA")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("the private key does not belong to the certificate")
	}
	return nil
}

// TestManyNamesAtOnce makes sure that a burst of new names on many replicas does not use all
// the connections of Postgres. A replica that waits for the storage lock of a name must not
// hold a connection for each name that it waits for. The names are in three registered domains,
// because the orders that run now count against the limit of 50 certificates for each domain.
func TestManyNamesAtOnce(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	const poolSize = 10 // The default of server.database-max-connections.
	db.SetMaxOpenConns(poolSize)
	ca := newFakeCA(t, 300*time.Millisecond)
	replicas := newReplicas(t, db, ca, 3)
	const count = 60
	machines := approvedMachines(t, db, count/newOrdersPerHour+1)
	peak, stop := watchConnections(db)
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := range count {
		name := fmt.Sprintf("n%d.%s", i, []string{"example.com", "example.net", "example.org"}[i%3])
		for _, r := range replicas {
			wg.Go(func() {
				// Each machine asks for 10 names, on all 3 replicas.
				ctx, cancel := context.WithTimeout(withMachine(t.Context(), machines[i/newOrdersPerHour]), 2*time.Minute)
				defer cancel()
				if _, err := r.issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: name}); err != nil {
					failed.Add(1)
					if failed.Load() < 4 {
						t.Errorf("IssueCert(%s) = %v", name, err)
					}
				}
			})
		}
	}
	wg.Wait()
	close(stop)
	t.Logf("peak connections: %d, failed: %d, orders: %d", peak.Load(), failed.Load(), ca.orders.Load())
	if failed.Load() != 0 {
		t.Errorf("%d requests failed", failed.Load())
	}
	if got := ca.orders.Load(); got != count {
		t.Errorf("the CA got %d orders, want %d", got, count)
	}
	if peak.Load() > poolSize+1 { // The monitor uses the pool too.
		t.Errorf("peak connections = %d, want at most %d", peak.Load(), poolSize+1)
	}
}

// TestMaintenanceRenewsOnce makes sure that replicas that hold the same certificate and renew it at
// the same time make one renewal order in total. The renewal of each replica takes the storage lock
// and then reads the certificate again. The replica that gets the lock second sees the new
// certificate, which is not in its renewal window, and does not order.
func TestMaintenanceRenewsOnce(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 200*time.Millisecond)
	ca.lifetime = 2 * time.Minute // The first certificate is in the renewal window at once.
	replicas := newReplicasChecking(t, db, ca, 3, time.Minute)
	machines := approvedMachines(t, db, 1)
	const name = "m.example.com"
	if _, err := replicas[0].issuer.IssueCert(withMachine(t.Context(), machines[0]), &api.IssueCertRequest{DnsName: name}); err != nil {
		t.Fatal(err)
	}
	// The server renews only a name that a machine reports.
	if err := store.ReportStatus(t.Context(), db, []store.CertificateStatus{{MachineID: machines[0].ID, DNSName: name}}); err != nil {
		t.Fatal(err)
	}
	ca.lifetime = 0 // The renewed certificate lives 60 days, so it is not in the window.
	for _, r := range replicas {
		if _, err := r.issuer.magic.CacheManagedCertificate(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		r.issuer.magic.RenewalWindowRatio = 0.9
	}
	before := ca.orders.Load()
	var wg sync.WaitGroup
	for _, r := range replicas {
		wg.Go(func() {
			if err := r.issuer.magic.RenewCertSync(t.Context(), name, false); err != nil {
				t.Errorf("RenewCertSync: %v", err)
			}
		})
	}
	wg.Wait()
	if got := ca.orders.Load() - before; got != 1 {
		t.Errorf("the replicas made %d renewal orders, want 1", got)
	}
}

// TestValidCertificateServedWhileRenewalFails makes sure that a machine gets the stored
// certificate while the renewal of it fails, as long as the certificate is valid. A failing CA
// or a paused name must not stop the machines from getting a certificate that still works. The
// test starts new replicas, as a rolling update does. Only the maintenance of CertMagic renews.
// A request never renews, because IssueCert loads the certificate into the cache first.
func TestValidCertificateServedWhileRenewalFails(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 10*time.Millisecond)
	machines := approvedMachines(t, db, 3)
	const name = "v.example.com"
	first := newReplicas(t, db, ca, 1)[0]
	if _, err := first.issuer.IssueCert(withMachine(t.Context(), machines[0]), &api.IssueCertRequest{DnsName: name}); err != nil {
		t.Fatal(err)
	}
	ca.fail.Store(true)
	replicas := newReplicas(t, db, ca, 2)
	for _, r := range replicas {
		// The certificate has 60 days. A renewal window of 100% puts it in the window.
		r.issuer.magic.RenewalWindowRatio = 1
	}
	for i, r := range append(replicas, replicas...) {
		res, err := r.issuer.IssueCert(withMachine(t.Context(), machines[1+i%2]), &api.IssueCertRequest{DnsName: name})
		if err != nil {
			t.Fatalf("request %d while the renewal fails: %v, want the valid certificate", i, err)
		}
		if err = checkPair(res); err != nil {
			t.Fatal(err)
		}
	}
}

// watchConnections counts the connections to the database of the test until stop is closed. It
// returns the largest count.
func watchConnections(db *sql.DB) (*atomic.Int32, chan struct{}) {
	var peak atomic.Int32
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				var n int32
				if err := db.QueryRowContext(context.Background(), "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()").Scan(&n); err == nil {
					peak.Store(max(peak.Load(), n))
				}
			}
		}
	}()
	return &peak, stop
}

// TestRevokeDuringOrderGivesNoKey makes sure that a machine that loses its access while the
// server orders its certificate gets no private key. Only an approved machine can get the stored key.
func TestRevokeDuringOrderGivesNoKey(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	for _, tt := range []struct { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
		name string
		lose func(ctx context.Context, db *sql.DB, id string) error
		want codes.Code
	}{
		{"revoked", func(ctx context.Context, db *sql.DB, id string) error {
			return store.SetMachineState(ctx, db, id, store.MachineRevoked)
		}, codes.PermissionDenied},
		{"deleted", func(ctx context.Context, db *sql.DB, id string) error {
			return store.DeleteMachine(ctx, db, id)
		}, codes.PermissionDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := storetest.OpenDB(t)
			ca := newFakeCA(t, 500*time.Millisecond)
			r := newReplicas(t, db, ca, 1)[0]
			machines := approvedMachines(t, db, 2)
			ctx := t.Context()
			var (
				res *api.IssueCertResponse
				err error
			)
			done := make(chan struct{})
			go func() {
				defer close(done)
				res, err = r.issuer.IssueCert(withMachine(ctx, machines[0]), &api.IssueCertRequest{DnsName: "x.example.com"})
			}()
			waitFor(t, 10*time.Second, "the order did not start", func() bool { return ca.orders.Load() == 1 })
			// The request has the machine from the cache of the authenticator. Only the database knows
			// the change.
			if loseErr := tt.lose(ctx, db, machines[0].ID); loseErr != nil {
				t.Fatal(loseErr)
			}
			<-done
			if wantCodeOf(err) != tt.want || res.GetPrivateKey() != "" {
				t.Errorf("IssueCert during an order = %v, want code %v and no key", err, tt.want)
			}
			res, err = r.issuer.IssueCert(withMachine(ctx, machines[1]), &api.IssueCertRequest{DnsName: "x.example.com"})
			if err != nil || res.GetPrivateKey() == "" {
				t.Errorf("IssueCert of an approved machine = %v, want a certificate with a key", err)
			}
			res, err = r.issuer.IssueCert(withMachine(ctx, machines[0]), &api.IssueCertRequest{DnsName: "x.example.com"})
			if wantCodeOf(err) != tt.want || res.GetPrivateKey() != "" {
				t.Errorf("IssueCert with a stored certificate = %v, want code %v and no key", err, tt.want)
			}
		})
	}
}

// TestConcurrentOrdersShareRateLimit makes sure that two replicas cannot both start an order for
// the last free place of a rate limit of the CA. The check and the record of the order are atomic.
func TestConcurrentOrdersShareRateLimit(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 300*time.Millisecond)
	replicas := newReplicas(t, db, ca, 2)
	machines := approvedMachines(t, db, 2)
	ctx := t.Context()
	for i := range domainLimit - 1 {
		if _, err := store.RecordACMEEvent(ctx, db, store.ACMEEvent{DNSName: fmt.Sprintf("seed%d.example.com", i), Success: true}); err != nil {
			t.Fatal(err)
		}
	}
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i, name := range []string{"a.example.com", "b.example.com"} {
		wg.Go(func() {
			callCtx, cancel := context.WithTimeout(withMachine(ctx, machines[i]), 30*time.Second)
			defer cancel()
			if _, err := replicas[i].issuer.IssueCert(callCtx, &api.IssueCertRequest{DnsName: name}); err == nil {
				admitted.Add(1)
			}
		})
	}
	wg.Wait()
	if got := admitted.Load(); got != 1 {
		t.Errorf("%d new names got a certificate with one free place in the limit, want 1", got)
	}
	if got := ca.orders.Load(); got != 1 {
		t.Errorf("the CA got %d orders, want 1", got)
	}
}
