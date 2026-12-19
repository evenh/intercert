package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/miekg/dns"
	"go.uber.org/zap"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// The tests in this file order certificates from Pebble, the test CA of Let's Encrypt, with the
// DNS-01 challenge. hack/test/pebble/compose.yaml starts Pebble and its mock DNS server. The
// tests skip unless INTERCERT_TEST_PEBBLE is set.
const (
	// pebbleEABDirectory is a Pebble that requires External Account Binding. Its key is in
	// hack/test/pebble/pebble-eab-config.json.
	pebbleEABDirectory = "https://localhost:14001/dir"
	pebbleEABKeyID     = "kid-1"
	pebbleEABMACKey    = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"
	challtestsrvAPI    = "http://localhost:8055"
	challtestsrvDNS    = "127.0.0.1:8053"
	pebbleRootsFile    = "testdata/pebble.minica.pem"
)

// challtestsrv is a libdns provider for the mock DNS server of Pebble. It puts the TXT records of
// the DNS-01 challenges in the server, so that the CA finds them.
type challtestsrv struct {
	skip    atomic.Bool // If true, the provider writes no record, so the challenge fails.
	appends atomic.Int32
}

func (c *challtestsrv) post(ctx context.Context, path string, body map[string]string) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, challtestsrvAPI+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("challtestsrv %s: %s", path, res.Status)
	}
	return nil
}

func host(zone string, rec libdns.Record) string {
	return dns.Fqdn(libdns.AbsoluteName(rec.RR().Name, zone))
}

func (c *challtestsrv) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c.appends.Add(1)
	if c.skip.Load() {
		return recs, nil
	}
	for _, rec := range recs {
		if err := c.post(ctx, "/set-txt", map[string]string{"host": host(zone, rec), "value": rec.RR().Data}); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

func (c *challtestsrv) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	for _, rec := range recs {
		if err := c.post(ctx, "/clear-txt", map[string]string{"host": host(zone, rec)}); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

// zoneResolver is a DNS server for the zone lookup and the propagation check of CertMagic. The
// mock DNS server of Pebble does not answer SOA queries, so this server answers them for the
// apex of each name (the last two labels) and forwards all other queries to the mock server.
func zoneResolver(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		if q.Qtype != dns.TypeSOA {
			res, _, forwardErr := new(dns.Client).Exchange(r, challtestsrvDNS)
			if forwardErr != nil {
				res = new(dns.Msg).SetRcode(r, dns.RcodeServerFailure)
			}
			_ = w.WriteMsg(res)
			return
		}
		res := new(dns.Msg).SetReply(r)
		labels := dns.SplitDomainName(q.Name)
		apex := dns.Fqdn(strings.Join(labels[max(len(labels)-2, 0):], "."))
		soa := &dns.SOA{
			Hdr: dns.RR_Header{Name: apex, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
			Ns:  "ns." + apex, Mbox: "hostmaster." + apex, Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60,
		}
		if apex == q.Name {
			res.Answer = append(res.Answer, soa)
		} else {
			res.Ns = append(res.Ns, soa) // No data: the name is not a zone.
		}
		_ = w.WriteMsg(res)
	})
	server := &dns.Server{PacketConn: conn, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

// caCounts counts the requests that create an account and an order at the CA.
type caCounts struct {
	accounts, orders atomic.Int32
	log              []string // The new orders that the CA got, for a failure message.
	mu               sync.Mutex
}

// countingProxy is an HTTPS proxy to Pebble that counts the new accounts and the new orders. It
// returns the directory URL and the certificate that the ACME client must trust.
func countingProxy(t *testing.T, pebbleRoots *x509.CertPool) (string, *caCounts, *x509.Certificate) {
	t.Helper()
	target, err := url.Parse("https://localhost:14000")
	if err != nil {
		t.Fatal(err)
	}
	counts := &caCounts{}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pebbleRoots, MinVersion: tls.VersionTLS13}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		proxy.ServeHTTP(rec, r)
		// Pebble rejects 5 percent of the nonces, so the ACME client sends some requests again.
		// Count only the requests that the CA accepted.
		if r.Method != http.MethodPost || rec.status >= http.StatusMultipleChoices {
			return
		}
		switch r.URL.Path {
		case "/sign-me-up": // The new account endpoint of Pebble.
			counts.accounts.Add(1)
		case "/order-plz": // The new order endpoint of Pebble.
			counts.orders.Add(1)
			counts.mu.Lock()
			counts.log = append(counts.log, time.Now().Format("15:04:05.000"))
			counts.mu.Unlock()
		}
	}))
	t.Cleanup(server.Close)
	return server.URL + "/dir", counts, server.Certificate()
}

// statusRecorder keeps the status code of a response.
type statusRecorder struct {
	http.ResponseWriter

	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// pebbleOptions set up a pebbleEnv.
type pebbleOptions struct {
	replicas, machines int
	// profile is the ACME profile of the orders, for example "tiny" for a certificate that lives
	// 45 seconds.
	profile string
	// checkEvery is the time between two looks for certificates to renew. Zero means one hour.
	checkEvery time.Duration
	// directory is the ACME directory. If it is empty, the orders go to Pebble.
	directory string
	// domains is the domain allowlist. If it is empty, it is example.com.
	domains []string
}

// pebbleEnv is a database with replicas that order from Pebble, and approved machines.
type pebbleEnv struct {
	db       *sql.DB
	replicas []*replica
	machines []store.Machine
	dns      *challtestsrv
	ca       *caCounts
}

// pebbleCA is what a test needs to order from Pebble: the mock DNS provider, the resolver for the
// zone lookup, the counting proxy and the roots that the ACME client trusts.
type pebbleCA struct {
	dns       *challtestsrv
	resolver  string
	directory string
	trusted   *x509.CertPool
	counts    *caCounts
	// eabMACKeyFile holds the MAC key of the External Account Binding. If it is empty, the
	// account has no binding.
	eabMACKeyFile string
}

// newPebbleCA skips the test unless INTERCERT_TEST_PEBBLE is set. If directory is not empty, the
// orders go there and not to Pebble.
func newPebbleCA(t *testing.T, directory string) *pebbleCA {
	t.Helper()
	if os.Getenv("INTERCERT_TEST_PEBBLE") == "" {
		t.Skip("INTERCERT_TEST_PEBBLE is not set. See hack/test/pebble/compose.yaml")
	}
	pebbleRoots := x509.NewCertPool()
	pemData, err := os.ReadFile(pebbleRootsFile)
	if err != nil || !pebbleRoots.AppendCertsFromPEM(pemData) {
		t.Fatalf("read %s: %v", pebbleRootsFile, err)
	}
	ca := &pebbleCA{dns: &challtestsrv{}, resolver: zoneResolver(t), directory: directory, trusted: pebbleRoots}
	if directory == "" {
		var proxyCert *x509.Certificate
		ca.directory, ca.counts, proxyCert = countingProxy(t, pebbleRoots)
		ca.trusted = x509.NewCertPool()
		ca.trusted.AddCert(proxyCert)
	}
	return ca
}

// use makes m order from the CA with the ACME issuer of the server. profile is the ACME profile
// of the orders.
func (c *pebbleCA) use(t *testing.T, m *certmagic.Config, profile string) {
	t.Helper()
	cfg := &config.ServerConfig{Directory: c.directory, Email: "test@example.com", Agree: true, DNSResolver: c.resolver}
	if c.eabMACKeyFile != "" {
		cfg.EABKeyID, cfg.EABMACKeyFile = pebbleEABKeyID, c.eabMACKeyFile
	}
	template, err := acmeTemplate(cfg, c.dns, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	template.TrustedRoots, template.Profile = c.trusted, profile
	// The propagation check needs the NS records of a real zone, which the mock DNS server does
	// not have, so the test turns it off.
	template.DNS01Solver.(*certmagic.DNS01Solver).PropagationTimeout = -1
	m.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(m, template)}
}

func newPebbleEnv(t *testing.T, opt pebbleOptions) *pebbleEnv {
	t.Helper()
	ca := newPebbleCA(t, opt.directory)
	db := storetest.OpenDB(t)
	env := &pebbleEnv{
		db:       db,
		replicas: newReplicasChecking(t, db, newFakeCA(t, 0), opt.replicas, cmp.Or(opt.checkEvery, time.Hour)),
		dns:      ca.dns,
		ca:       ca.counts,
	}
	env.machines = approvedMachines(t, db, opt.machines)
	for _, r := range env.replicas {
		ca.use(t, r.issuer.magic, opt.profile)
		if len(opt.domains) > 0 {
			r.issuer.policy.allowlist = newAllowlist(opt.domains, slog.New(slog.DiscardHandler))
		}
	}
	return env
}

// events returns the ACME events of the last hour, the oldest first.
func (e *pebbleEnv) events(t *testing.T) []store.ACMEEvent {
	t.Helper()
	events, err := store.ListACMEEvents(t.Context(), e.db, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// issue asks replica r for the certificate of name, as machine m.
func (e *pebbleEnv) issue(t *testing.T, r, m int, name string) (*x509.Certificate, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(withMachine(t.Context(), e.machines[m]), 90*time.Second)
	defer cancel()
	res, err := e.replicas[r].issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: name})
	if err != nil {
		return nil, err
	}
	if err = checkPair(res); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(res.GetCertificate()))
	return x509.ParseCertificate(block.Bytes)
}

// TestPebbleObtain makes sure that the server gets a certificate for a name and for a wildcard
// from a real ACME CA, and records the order in the database.
func TestPebbleObtain(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 1, machines: 1})
	for _, name := range []string{"a.example.com", "*.example.com"} {
		cert, err := env.issue(t, 0, 0, name)
		if err != nil {
			t.Fatalf("IssueCert(%s) = %v", name, err)
		}
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != name {
			t.Errorf("%s: the certificate has the names %v", name, cert.DNSNames)
		}
		if cert.Issuer.CommonName == cert.Subject.CommonName {
			t.Errorf("%s: the certificate is self-signed", name)
		}
	}
	history, err := store.ListCertificateHistory(t.Context(), env.db)
	if err != nil || len(history) != 2 {
		t.Fatalf("certificate history = %d rows, %v, want 2", len(history), err)
	}
	events, err := store.ListACMEEvents(t.Context(), env.db, time.Now().Add(-time.Hour))
	if err != nil || len(events) != 2 || !events[0].Success || !events[1].Success {
		t.Fatalf("ACME events = %+v, %v, want 2 successes", events, err)
	}
	if orders, listErr := store.ListOrders(t.Context(), env.db); listErr != nil || len(orders) != 0 {
		t.Errorf("orders that run now = %+v, %v, want none", orders, listErr)
	}
}

// TestPebbleForcedRenewal makes sure that a forced renewal gets a new certificate from the CA.
func TestPebbleForcedRenewal(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 1, machines: 1})
	const name = "r.example.com"
	first, err := env.issue(t, 0, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	admin := withPrincipal(t.Context(), roleAdmin)
	if _, err = env.replicas[0].admin.RenewCertificate(admin, &api.RenewCertificateRequest{DnsName: name}); err != nil {
		t.Fatalf("RenewCertificate = %v", err)
	}
	second, err := env.issue(t, 0, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	if first.SerialNumber.Cmp(second.SerialNumber) == 0 {
		t.Error("a forced renewal gave the same certificate")
	}
}

// TestPebbleFailedValidation makes sure that a failed DNS-01 challenge records the problem of the
// CA and pauses the name, so that the next request does not make a new order.
func TestPebbleFailedValidation(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 1, machines: 1})
	const name = "f.example.com"
	env.dns.skip.Store(true)
	if _, err := env.issue(t, 0, 0, name); err == nil {
		t.Fatal("the server got a certificate with no DNS record")
	}
	events, err := store.ListACMEEvents(t.Context(), env.db, time.Now().Add(-time.Hour))
	if err != nil || len(events) != 1 || events[0].Success || events[0].Problem == "" {
		t.Fatalf("ACME events = %+v, %v, want one failure with a problem of the CA", events, err)
	}
	if pause, pauseErr := store.ACMEPauseOf(t.Context(), env.db, name); pauseErr != nil || pause == nil {
		t.Fatalf("pause = %+v, %v, want a pause", pause, pauseErr)
	}

	env.dns.skip.Store(false)
	before := env.dns.appends.Load()
	if _, err = env.issue(t, 0, 0, name); err == nil {
		t.Fatal("the server ordered for a paused name")
	}
	if got := env.dns.appends.Load(); got != before {
		t.Errorf("a paused name made %d new challenges, want 0", got-before)
	}
}

// TestPebbleReplicasMakeOneOrder makes sure that machines that ask for one name on three replicas
// at the same time cause one order at the CA.
func TestPebbleReplicasMakeOneOrder(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 3, machines: 6})
	const name = "o.example.com"
	serials := make([]string, len(env.machines))
	var wg sync.WaitGroup
	for i := range env.machines {
		wg.Go(func() {
			cert, err := env.issue(t, i%len(env.replicas), i, name)
			if err != nil {
				t.Errorf("machine %d: %v", i, err)
				return
			}
			serials[i] = cert.SerialNumber.String()
		})
	}
	wg.Wait()
	for _, s := range serials {
		if s != serials[0] {
			t.Fatalf("the machines got different certificates: %v", serials)
		}
	}
	if got := env.dns.appends.Load(); got != 1 {
		t.Errorf("the CA made %d challenges, want 1 (one order)", got)
	}
	if got := env.ca.orders.Load(); got != 1 {
		t.Errorf("the CA got %d new orders at %v, want 1. Events: %+v", got, env.ca.log, env.events(t))
	}
	// The replicas start at the same time. The storage lock must give them one ACME account.
	if got := env.ca.accounts.Load(); got != 1 {
		t.Errorf("the replicas made %d ACME accounts, want 1", got)
	}
}

// listen starts the listener of each replica, as server.Run does, so that a notification about a
// renewal reaches the streams of all replicas.
func (e *pebbleEnv) listen(t *testing.T) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	for _, r := range e.replicas {
		go listen(t.Context(), e.db, r.storage, r.issuer, newAuthenticator(nil, logger), logger)
	}
}

// TestPebbleNaturalRenewal makes sure that a certificate that nobody renews by hand gets renewed
// when it is near its end, and that a stream on another replica gets the event. A certificate of
// the tiny profile lives 45 seconds, so CertMagic renews it after about 30 seconds.
func TestPebbleNaturalRenewal(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 2, machines: 1, profile: "tiny", checkEvery: time.Second})
	env.listen(t)
	const name = "n.example.com"
	// The stream is on replica 1. Replica 0 gets the certificate and renews it.
	events, unsubscribe := env.replicas[1].issuer.renewals.subscribe(env.machines[0].ID, []string{name})
	defer unsubscribe()
	first, err := env.issue(t, 0, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	// The machine reports that it uses the name, so that the server renews it.
	if err = store.ReportStatus(t.Context(), env.db, []store.CertificateStatus{{MachineID: env.machines[0].ID, DNSName: name}}); err != nil {
		t.Fatal(err)
	}
	select {
	case event, open := <-events:
		if !open || event.GetDnsName() != name {
			t.Fatalf("renewal event = %v, open %v, want the name %s", event, open, name)
		}
	case <-time.After(75 * time.Second):
		t.Fatal("no renewal event after 75 seconds")
	}
	second, err := env.issue(t, 1, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	if first.SerialNumber.Cmp(second.SerialNumber) == 0 {
		t.Error("the renewal event came, but the certificate did not change")
	}
	got := env.events(t) // The newest first.
	if len(got) < 2 || !got[0].Renewal || !got[0].Success || got[1].Renewal {
		t.Errorf("ACME events = %+v, want an order and then a successful renewal", got)
	}
}

// TestPebbleRejectedIdentifier makes sure that an order that the CA rejects gives its problem
// type, counts against the limits of the CA, and pauses the name.
func TestPebbleRejectedIdentifier(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	// The domain is in the block list of Pebble (see hack/test/pebble/pebble-config.json).
	const name = "blocked-domain.example"
	env := newPebbleEnv(t, pebbleOptions{replicas: 1, machines: 1, domains: []string{name}})
	if _, err := env.issue(t, 0, 0, name); err == nil {
		t.Fatal("the server got a certificate for a name that the CA rejects")
	}
	events := env.events(t)
	if len(events) != 1 || events[0].Success || !strings.HasSuffix(events[0].Problem, ":rejectedIdentifier") {
		t.Fatalf("ACME events = %+v, want one failure with the problem rejectedIdentifier", events)
	}
	if !countsForCA(events[0]) {
		t.Error("a rejected order does not count against the limits of the CA")
	}
	if pause, err := store.ACMEPauseOf(t.Context(), env.db, name); err != nil || pause == nil {
		t.Errorf("pause = %+v, %v, want a pause", pause, err)
	}
	if got := env.ca.accounts.Load(); got != 1 {
		t.Errorf("accounts = %d, want 1", got)
	}
}

// TestPebbleCADown makes sure that a failure before the CA answers does not count against the
// limits of the CA. The CA never saw the order, so the limit must stay free.
func TestPebbleCADown(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	env := newPebbleEnv(t, pebbleOptions{replicas: 1, machines: 1, directory: "https://127.0.0.1:1/dir"})
	if _, err := env.issue(t, 0, 0, "d.example.com"); err == nil {
		t.Fatal("the server got a certificate from a CA that is down")
	}
	events := env.events(t)
	if len(events) != 1 || events[0].Success || events[0].Problem != "" {
		t.Fatalf("ACME events = %+v, want one failure with no problem of the CA", events)
	}
	if countsForCA(events[0]) {
		t.Error("a failure before the CA answered counts against the limits of the CA")
	}
	if c := countLimits(events, time.Now()); c.orders != 0 || len(c.failure) != 0 {
		t.Errorf("limit counts = %+v, want none", c)
	}
}

// TestPebbleExternalAccount makes sure that the server gets a certificate from a CA that requires
// External Account Binding, as DigiCert does, and that the CA refuses an account without it.
func TestPebbleExternalAccount(t *testing.T) { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
	keyFile := filepath.Join(t.TempDir(), "eab-mac-key")
	if err := os.WriteFile(keyFile, []byte(pebbleEABMACKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct { //nolint:paralleltest // NewIssuerService sets a global of CertMagic.
		name    string
		keyFile string
		wantErr bool
	}{
		{name: "without binding", wantErr: true},
		{name: "with binding", keyFile: keyFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newPebbleCA(t, pebbleEABDirectory)
			ca.eabMACKeyFile = tc.keyFile
			db := storetest.OpenDB(t)
			r := newReplicasChecking(t, db, newFakeCA(t, 0), 1, time.Hour)[0]
			ca.use(t, r.issuer.magic, "")
			m := approvedMachines(t, db, 1)[0]
			ctx, cancel := context.WithTimeout(withMachine(t.Context(), m), 90*time.Second)
			defer cancel()
			res, err := r.issuer.IssueCert(ctx, &api.IssueCertRequest{DnsName: "eab.example.com"})
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Fatalf("IssueCert = %v, want error %v", err, tc.wantErr)
			}
			if err == nil {
				if pairErr := checkPair(res); pairErr != nil {
					t.Fatal(pairErr)
				}
			}
		})
	}
}
