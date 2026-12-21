package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestRevokeEndsAccessOnAllReplicas makes sure that a revoke on one replica drops the cached state
// of the machine and ends its renewal stream on another replica at once. It also makes sure that
// the listener drops the cache after a lost connection, because a lost notification can be a revoke.
func TestRevokeEndsAccessOnAllReplicas(t *testing.T) { //nolint:paralleltest // newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	replicas := newReplicas(t, db, newFakeCA(t, 0), 2)
	id := approvedMachines(t, db, 1)[0].ID
	a, b := replicas[0], replicas[1]
	auth := newAuthenticator(func(ctx context.Context, id, ip string) (store.Machine, error) {
		return store.SeenMachine(ctx, db, id, ip)
	}, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { listen(ctx, db, b.storage, b.issuer, auth, slog.New(slog.DiscardHandler)) })
	t.Cleanup(func() { cancel(); wg.Wait() })

	if m, err := auth.machine(ctx, id); err != nil || m.State != store.MachineApproved {
		t.Fatalf("machine = %v, %v, want approved", m.State, err)
	}
	events, unsubscribe := b.issuer.renewals.subscribe(id, []string{"a.example.com"})
	defer unsubscribe()
	waitListening(t, a, id, events)

	if _, err := a.admin.RevokeMachine(withPrincipal(ctx, roleAdmin), &api.RevokeMachineRequest{MachineId: id}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, events)
	if m, err := auth.machine(ctx, id); err != nil || m.State != store.MachineRevoked {
		t.Errorf("machine on replica B after the revoke = %v, %v, want revoked", m.State, err)
	}

	// A change without a notification, and a lost listener connection.
	if err := store.SetMachineState(ctx, db, id, store.MachineApproved); err != nil {
		t.Fatal(err)
	}
	auth.forget(id)
	if m, err := auth.machine(ctx, id); err != nil || m.State != store.MachineApproved {
		t.Fatalf("machine = %v, %v, want approved", m.State, err)
	}
	if err := store.SetMachineState(ctx, db, id, store.MachineRevoked); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE application_name = current_setting('application_name') AND pid <> pg_backend_pid()
		AND query LIKE 'SELECT clock_timestamp%'`); err != nil {
		t.Fatal(err)
	}
	// The cache entry lives for machineCacheTTL. Only the gap of the listener can drop it sooner.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if m, err := auth.machine(ctx, id); err == nil && m.State == store.MachineRevoked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the listener did not drop the cache after a new connection")
		}
	}
}

// waitListening sends reconcile requests for the machine from replica a until the stream gets one.
// Then the listener of the stream works.
func waitListening(t *testing.T, a *replica, id string, events <-chan *api.OnCertificateRenewalResponse) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if err := a.issuer.checks.reconcile(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		select {
		case <-events:
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("the listener does not get notifications")
}

// waitClosed waits until the stream is closed.
func waitClosed(t *testing.T, events <-chan *api.OnCertificateRenewalResponse) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case _, open := <-events:
			if !open {
				return
			}
		case <-timeout:
			t.Fatal("the renewal stream is still open after the revoke")
		}
	}
}

// TestCompromisedRevokeReplacesKeys makes sure that a revoke of a compromised machine gets a new
// key for each name of the machine, and revokes the old certificate only after the renewal worked.
func TestCompromisedRevokeReplacesKeys(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 10*time.Millisecond)
	r := newReplicas(t, db, ca, 1)[0]
	machines := approvedMachines(t, db, 2)
	ctx := t.Context()
	issue := func(m store.Machine, name string) *x509.Certificate {
		t.Helper()
		if _, err := r.issuer.IssueCert(withMachine(ctx, m), &api.IssueCertRequest{DnsName: name}); err != nil {
			t.Fatalf("IssueCert(%s) = %v", name, err)
		}
		cert, err := r.issuer.storedCertificate(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	// Machine 0 ordered c.example.com, and reported the wildcard that machine 1 ordered. It also
	// reported a name without a certificate. Only machine 1 has x.example.com.
	old := map[string]*x509.Certificate{
		"c.example.com": issue(machines[0], "c.example.com"),
		"*.example.com": issue(machines[1], "*.example.com"),
		"x.example.com": issue(machines[1], "x.example.com"),
	}
	if err := store.ReportStatus(ctx, db, []store.CertificateStatus{
		{MachineID: machines[0].ID, DNSName: "*.example.com"}, {MachineID: machines[0].ID, DNSName: "none.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	admin := withPrincipal(ctx, roleAdmin)

	res, err := r.admin.RevokeMachine(admin, &api.RevokeMachineRequest{MachineId: machines[0].ID, Compromised: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(slices.Values(res.GetRenewingNames())); !slices.Equal(got, []string{"*.example.com", "c.example.com"}) {
		t.Fatalf("renewing names = %v, want the wildcard and c.example.com", got)
	}
	r.admin.background.Wait()
	revoked := ca.revocations()
	for _, name := range res.GetRenewingNames() {
		cert, certErr := r.issuer.storedCertificate(ctx, name)
		if certErr != nil {
			t.Fatal(certErr)
		}
		if bytes.Equal(cert.RawSubjectPublicKeyInfo, old[name].RawSubjectPublicKeyInfo) {
			t.Errorf("%s has the old key", name)
		}
		if reason, ok := revoked[old[name].SerialNumber.String()]; !ok || reason != acme.ReasonKeyCompromise {
			t.Errorf("old certificate of %s: revoked %v with reason %d, want keyCompromise", name, ok, reason)
		}
	}
	if len(revoked) != 2 {
		t.Errorf("the CA revoked %d certificates, want 2", len(revoked))
	}
	assertKeyAudit(t, db, map[string]string{"*.example.com": "replace_key", "c.example.com": "replace_key"})

	// A failed renewal keeps the old certificate valid. The wildcard had a forced renewal in the
	// last hour, so the limit stops it before the CA sees it.
	ca.fail.Store(true)
	if _, err = r.admin.RevokeMachine(admin, &api.RevokeMachineRequest{MachineId: machines[1].ID, Compromised: true}); err != nil {
		t.Fatal(err)
	}
	r.admin.background.Wait()
	if got := len(ca.revocations()); got != 2 {
		t.Errorf("the CA revoked %d certificates after failed renewals, want still 2", got)
	}
	if cert, certErr := r.issuer.storedCertificate(ctx, "x.example.com"); certErr != nil || !cert.Equal(old["x.example.com"]) {
		t.Errorf("x.example.com after a failed renewal = %v, want the old certificate", certErr)
	}
	assertKeyAudit(t, db, map[string]string{"*.example.com": "replace_key_failed", "x.example.com": "replace_key_failed"})
}

// TestRevokeStopsReplacementsAtShutdown makes sure that a key replacement that the stopping server
// does not start has an audit entry.
func TestRevokeStopsReplacementsAtShutdown(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 10*time.Millisecond)
	r := newReplicas(t, db, ca, 1)[0]
	m := approvedMachines(t, db, 1)[0]
	ctx := t.Context()
	if _, err := r.issuer.IssueCert(withMachine(ctx, m), &api.IssueCertRequest{DnsName: "s.example.com"}); err != nil {
		t.Fatal(err)
	}
	stopping := make(chan struct{})
	close(stopping)
	r.admin.stopping = stopping
	if _, err := r.admin.RevokeMachine(withPrincipal(ctx, roleAdmin), &api.RevokeMachineRequest{MachineId: m.ID, Compromised: true}); err != nil {
		t.Fatal(err)
	}
	r.admin.waitBackground()
	assertKeyAudit(t, db, map[string]string{"s.example.com": "replace_key_failed"})
	if got := len(ca.revocations()); got != 0 {
		t.Errorf("the CA revoked %d certificates, want 0", got)
	}
}

// TestRevokeStopsWhileReplacing makes sure that the names that wait have their audit entries at
// once when the server stops during a replacement, and that the replacement in progress finishes.
func TestRevokeStopsWhileReplacing(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic, and newReplicas sets an environment variable.
	db := storetest.OpenDB(t)
	ca := newFakeCA(t, 10*time.Millisecond)
	r := newReplicas(t, db, ca, 1)[0]
	m := approvedMachines(t, db, 1)[0]
	ctx := t.Context()
	for _, name := range []string{"a.example.com", "b.example.com"} {
		if _, err := r.issuer.IssueCert(withMachine(ctx, m), &api.IssueCertRequest{DnsName: name}); err != nil {
			t.Fatal(err)
		}
	}
	started, release := make(chan string, 2), make(chan struct{})
	renew := r.admin.renew
	r.admin.renew = func(ctx context.Context, name string) error {
		started <- name
		<-release
		return renew(ctx, name)
	}
	stopping := make(chan struct{})
	r.admin.stopping = stopping
	res, err := r.admin.RevokeMachine(withPrincipal(ctx, roleAdmin), &api.RevokeMachineRequest{MachineId: m.ID, Compromised: true})
	if err != nil {
		t.Fatal(err)
	}
	first := <-started
	close(stopping)
	var second string
	for _, name := range res.GetRenewingNames() {
		if name != first {
			second = name
		}
	}
	waitFor(t, 10*time.Second, "the audit entry of the name that waits", func() bool {
		actions, listErr := store.ListAdminActions(ctx, db, 100)
		return listErr == nil && slices.ContainsFunc(actions, func(a store.AdminAction) bool {
			return a.Action == "replace_key_failed" && slices.Equal(a.DNSNames, []string{second})
		})
	})
	close(release)
	r.admin.background.Wait()
	assertKeyAudit(t, db, map[string]string{first: "replace_key", second: "replace_key_failed"})
}

// assertKeyAudit makes sure that the newest audit entry of each name has the action.
func assertKeyAudit(t *testing.T, db *sql.DB, want map[string]string) {
	t.Helper()
	actions, err := store.ListAdminActions(t.Context(), db, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range actions { // The newest come first.
		if len(a.DNSNames) == 1 {
			if _, ok := got[a.DNSNames[0]]; !ok {
				got[a.DNSNames[0]] = a.Action
			}
		}
	}
	for name, action := range want {
		if got[name] != action {
			t.Errorf("audit of %s = %q, want %q", name, got[name], action)
		}
	}
}

// TestPebbleCompromisedRevoke makes sure that a revoke of a compromised machine gets a new key from
// a real ACME CA, and that the CA revokes the old certificate with the reason keyCompromise.
func TestPebbleCompromisedRevoke(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 1, machines: 1})
	const name = "k.example.com"
	first, err := env.issue(t, 0, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	r := env.replicas[0]
	res, err := r.admin.RevokeMachine(withPrincipal(t.Context(), roleAdmin),
		&api.RevokeMachineRequest{MachineId: env.machines[0].ID, Compromised: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.GetRenewingNames(), []string{name}) {
		t.Fatalf("renewing names = %v, want %s", res.GetRenewingNames(), name)
	}
	r.admin.background.Wait()
	second, err := r.issuer.storedCertificate(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.RawSubjectPublicKeyInfo, second.RawSubjectPublicKeyInfo) {
		t.Fatal("the new certificate has the old key")
	}
	if st := pebbleCertStatus(t, second); st.Status != "Valid" {
		t.Errorf("new certificate: status %q, want Valid", st.Status)
	}
	if st := pebbleCertStatus(t, first); st.Status != "Revoked" || st.Reason == nil || *st.Reason != acme.ReasonKeyCompromise {
		t.Errorf("old certificate: status %q, reason %v, want Revoked with keyCompromise", st.Status, st.Reason)
	}
}

// pebbleStatus is the status of a certificate in the management API of Pebble.
type pebbleStatus struct {
	Status string `json:"Status"`
	Reason *int   `json:"Reason"`
}

// pebbleCertStatus returns the status of cert from the management API of Pebble.
func pebbleCertStatus(t *testing.T, cert *x509.Certificate) pebbleStatus {
	t.Helper()
	roots := x509.NewCertPool()
	pemData, err := os.ReadFile(pebbleRootsFile)
	if err != nil || !roots.AppendCertsFromPEM(pemData) {
		t.Fatalf("read %s: %v", pebbleRootsFile, err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://localhost:15000/cert-status-by-serial/"+cert.SerialNumber.Text(16), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNotFound {
		t.Skip("this Pebble version has no /cert-status-by-serial")
	}
	var st pebbleStatus
	if err = json.NewDecoder(res.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestUIRevokeCompromised makes sure that the machine page has the compromised revoke, and that it
// sends the flag.
func TestUIRevokeCompromised(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	_, admin := u.login([]string{"intercert.admin"})
	if _, body := u.request(http.MethodGet, "/machines/m1", admin, nil); !strings.Contains(body, `name="compromised" value="true"`) {
		t.Fatal("the machine page has no compromised revoke")
	}
	res, _ := u.request(http.MethodPost, "/machines/m1/revoke", admin, url.Values{"compromised": {"true"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("compromised revoke = %d", res.StatusCode)
	}
	audit, err := u.ui.admin.ListAudit(withPrincipal(t.Context(), roleViewer), &api.ListAuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if e := audit.GetEntries()[0]; e.GetAction() != "revoke_machine" || e.GetDetail() != "compromised" {
		t.Errorf("audit entry = %s %q, want revoke_machine with the detail compromised", e.GetAction(), e.GetDetail())
	}
}
