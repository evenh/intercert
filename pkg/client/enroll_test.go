package client

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/identity"
)

// fakeEnrollment is an EnrollmentServiceClient. Enroll and GetEnrollment return the states in
// order. An approved state comes with a certificate from ca.
type fakeEnrollment struct {
	ca         *identity.CA
	states     []api.EnrollmentState
	csr        *x509.CertificateRequest
	authHeader []string
	gets       int
	getErr     error // If set, GetEnrollment returns it.
	renewErr   error // If set, RenewIdentity returns it.
	renews     int
	lifetime   time.Duration // The lifetime of a renewed identity. Zero means 30 days.
}

func (f *fakeEnrollment) next() (*api.Enrollment, error) {
	state := f.states[0]
	f.states = f.states[1:]
	res := &api.Enrollment{State: state}
	if state == api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		der, err := f.ca.Sign(f.csr.PublicKey, f.csr.Subject.CommonName, 30*24*time.Hour)
		if err != nil {
			return nil, err
		}
		res.IdentityCertificate = der
	}
	return res, nil
}

func (f *fakeEnrollment) Enroll(ctx context.Context, in *api.EnrollRequest, _ ...grpc.CallOption) (*api.EnrollResponse, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	f.authHeader = md.Get("authorization")
	csr, err := x509.ParseCertificateRequest(in.GetCsr())
	if err != nil {
		return nil, err
	}
	f.csr = csr
	e, err := f.next()
	return &api.EnrollResponse{Enrollment: e}, err
}

func (f *fakeEnrollment) GetEnrollment(context.Context, *api.GetEnrollmentRequest, ...grpc.CallOption) (*api.GetEnrollmentResponse, error) {
	f.gets++
	if f.getErr != nil {
		return nil, f.getErr
	}
	e, err := f.next()
	return &api.GetEnrollmentResponse{Enrollment: e}, err
}

func (f *fakeEnrollment) RenewIdentity(context.Context, *api.RenewIdentityRequest, ...grpc.CallOption) (*api.RenewIdentityResponse, error) {
	if f.renewErr != nil {
		return nil, f.renewErr
	}
	f.renews++
	der, err := f.ca.Sign(f.csr.PublicKey, f.csr.Subject.CommonName, cmp.Or(f.lifetime, 30*24*time.Hour))
	return &api.RenewIdentityResponse{IdentityCertificate: der}, err
}

func testIdentityCA(t *testing.T) *identity.CA {
	t.Helper()
	ca, err := identity.LoadOrCreateCA(t.Context(), &certmagic.FileStorage{Path: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestEnrollWaitsForApproval(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeEnrollment{ca: ca, states: []api.EnrollmentState{
			api.EnrollmentState_ENROLLMENT_STATE_PENDING,
			api.EnrollmentState_ENROLLMENT_STATE_PENDING,
			api.EnrollmentState_ENROLLMENT_STATE_APPROVED,
		}}
		start := time.Now()
		if err = enroll(
			t.Context(),
			fake,
			id,
			enrollment{hostname: "web1", key: "secret"},
			slog.New(slog.DiscardHandler),
		); err != nil {
			t.Fatal(err)
		}
		if fake.gets != 2 || time.Since(start) != enrollPollFirst*3 {
			t.Errorf("GetEnrollment calls = %d after %v, want 2 after %v", fake.gets, time.Since(start), enrollPollFirst*3)
		}
		if len(fake.authHeader) != 1 || fake.authHeader[0] != "Bearer secret" {
			t.Errorf("authorization metadata = %v, want Bearer secret", fake.authHeader)
		}
		if !id.valid(time.Now()) {
			t.Fatal("the machine has no valid identity after approval")
		}

		// The identity stays on disk. The check is in the bubble, because the certificate has
		// the fake time of the bubble.
		again, err := loadIdentity(dir)
		if err != nil || !again.valid(time.Now()) {
			t.Fatalf("loadIdentity after enrollment = %v, valid %v", err, again != nil && again.valid(time.Now()))
		}
	})
}

func TestEnrollFailsWhenDenied(t *testing.T) {
	t.Parallel()
	id, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeEnrollment{states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_DENIED}}
	if err = enroll(t.Context(), fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("enroll of a denied machine returned nil")
	}
	if len(fake.authHeader) != 0 {
		t.Errorf("enroll without a key sent authorization metadata %v", fake.authHeader)
	}
}

// countingEnrollment counts the Enroll calls of a fakeEnrollment.
type countingEnrollment struct {
	*fakeEnrollment

	calls atomic.Int32
}

func (c *countingEnrollment) Enroll(ctx context.Context, in *api.EnrollRequest, opts ...grpc.CallOption) (*api.EnrollResponse, error) {
	c.calls.Add(1)
	return c.fakeEnrollment.Enroll(ctx, in, opts...)
}

// TestEnrollWaitsWhenDenied makes sure that a denied machine does not make the client exit. It
// asks again only after identityRecheck.
func TestEnrollWaitsWhenDenied(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		denied := api.EnrollmentState_ENROLLMENT_STATE_DENIED
		fake := &countingEnrollment{fakeEnrollment: &fakeEnrollment{states: []api.EnrollmentState{denied, denied}}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- enrollUntilAccepted(ctx, fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler))
		}()
		synctest.Wait()
		if n := fake.calls.Load(); n != 1 {
			t.Fatalf("Enroll calls = %d, want 1", n)
		}
		time.Sleep(identityRecheck)
		synctest.Wait()
		if n := fake.calls.Load(); n != 2 {
			t.Fatalf("Enroll calls = %d after the recheck, want 2", n)
		}
		select {
		case err = <-done:
			t.Fatalf("enrollUntilAccepted returned %v, want it to wait", err)
		default:
		}
		cancel()
		if err = <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("enrollUntilAccepted = %v, want context canceled", err)
		}
	})
}

// keyEnrollment is an EnrollmentServiceClient that rejects an enrollment key with Unauthenticated
// and fails the first unavailable calls with Unavailable.
type keyEnrollment struct {
	*fakeEnrollment

	unavailable int
	calls       int
}

func (k *keyEnrollment) Enroll(ctx context.Context, in *api.EnrollRequest, opts ...grpc.CallOption) (*api.EnrollResponse, error) {
	k.calls++
	if k.unavailable > 0 {
		k.unavailable--
		return nil, status.Error(codes.Unavailable, "down")
	}
	if md, _ := metadata.FromOutgoingContext(ctx); len(md.Get("authorization")) > 0 {
		return nil, status.Error(codes.Unauthenticated, "unknown enrollment key")
	}
	return k.fakeEnrollment.Enroll(ctx, in, opts...)
}

// TestEnrollWithoutRejectedKey makes sure that the client enrolls again without a key that the
// server does not accept.
func TestEnrollWithoutRejectedKey(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	id, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fake := &keyEnrollment{fakeEnrollment: &fakeEnrollment{ca: ca, states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_APPROVED}}}
	if err = enrollUntilAccepted(t.Context(), fake, id, enrollment{hostname: "web1", key: "old"}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 2 {
		t.Errorf("Enroll calls = %d, want 2", fake.calls)
	}
}

// TestEnrollRetriesWhenUnavailable makes sure that the client waits and tries again if the server
// cannot be reached.
func TestEnrollRetriesWhenUnavailable(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		fake := &keyEnrollment{
			fakeEnrollment: &fakeEnrollment{ca: ca, states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_APPROVED}},
			unavailable:    2,
		}
		start := time.Now()
		if err = enrollUntilAccepted(t.Context(), fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		if fake.calls != 3 || time.Since(start) <= 0 {
			t.Errorf("Enroll calls = %d after %v, want 3 after a wait", fake.calls, time.Since(start))
		}
	})
}

func TestLoadIdentityKeepsTheKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.id != second.id {
		t.Fatal("a second load made a new machine key")
	}
	if first.valid(time.Now()) {
		t.Fatal("a new machine has a valid identity")
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(filepath.Join(dir, identityKeyFile))
		if statErr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, %v, want 0600", info.Mode().Perm(), statErr)
		}
	}
}

func TestSetCertificateRejectsAnotherKey(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	id, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.Sign(other.key.Public(), "other", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = id.setCertificate(der); err == nil {
		t.Fatal("setCertificate accepted a certificate for another key")
	}
}

// TestEnrollStopsWhenMachineDeleted makes sure that the client stops to wait when an
// administrator deletes the pending machine.
func TestEnrollStopsWhenMachineDeleted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeEnrollment{
			states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_PENDING},
			getErr: status.Error(codes.NotFound, "the machine is not enrolled"),
		}
		err = enroll(t.Context(), fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler))
		if status.Code(errors.Unwrap(err)) != codes.NotFound || fake.gets != 1 {
			t.Fatalf("enroll = %v after %d calls, want NotFound after 1 call", err, fake.gets)
		}
	})
}

// TestRenewIdentityWaitsWhenClockIsAhead makes sure that a client whose clock is ahead of the
// server does not renew its identity again and again. Each new identity is then due at once.
func TestRenewIdentityWaitsWhenClockIsAhead(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeEnrollment{ca: ca, states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_APPROVED}}
		if err = enroll(t.Context(), fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		// NotBefore is 5 minutes in the past, so 2/3 of a lifetime of 1 minute is already over.
		fake.lifetime = time.Minute
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			_ = renewIdentity(ctx, fake, id, slog.New(slog.DiscardHandler))
			close(done)
		}()
		time.Sleep(time.Until(id.renewAt()) + 10*time.Minute)
		synctest.Wait()
		cancel()
		<-done
		if fake.renews < 2 || fake.renews > 11 {
			t.Errorf("renewals in 10 minutes = %d, want at most one each %v", fake.renews, minIdentityRetry)
		}
	})
}

func TestRenewIdentity(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeEnrollment{ca: ca, states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_APPROVED}}
		if err = enroll(
			t.Context(),
			fake,
			id,
			enrollment{hostname: "web1"},
			slog.New(slog.DiscardHandler),
		); err != nil {
			t.Fatal(err)
		}
		first := id.cert.Load().Leaf
		if want := first.NotBefore.Add(first.NotAfter.Sub(first.NotBefore) * 2 / 3); !id.renewAt().Equal(want) {
			t.Fatalf("renewAt = %v, want %v", id.renewAt(), want)
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			renewIdentity(ctx, fake, id, slog.New(slog.DiscardHandler))
			close(done)
		}()
		time.Sleep(time.Until(id.renewAt()) + time.Second)
		synctest.Wait()
		if renewed := id.cert.Load().Leaf; renewed.SerialNumber.Cmp(first.SerialNumber) == 0 {
			t.Fatal("the client did not renew its identity at 2/3 of the lifetime")
		}
		cancel()
		<-done
	})
}

// TestRenewIdentityStopsWhenExpired makes sure that the client stops when its identity expired
// and the renewal fails, because it cannot call the server then.
func TestRenewIdentityStopsWhenExpired(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeEnrollment{ca: ca, states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_APPROVED}}
		if err = enroll(t.Context(), fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		fake.renewErr = errors.New("server down")
		time.Sleep(time.Until(id.cert.Load().Leaf.NotAfter) + time.Hour)
		if err = renewIdentity(t.Context(), fake, id, slog.New(slog.DiscardHandler)); err == nil {
			t.Fatal("renewIdentity returned nil for an expired identity")
		}
	})
}

// downIssuer is a client of the issuer service that cannot reach the server.
type downIssuer struct {
	api.CertificateIssuerServiceClient
}

func (downIssuer) Ping(context.Context, *api.PingRequest, ...grpc.CallOption) (*api.PingResponse, error) {
	return nil, status.Error(codes.Unavailable, "down")
}

// TestPingUntilUpReturnsWhenIdentityExpires makes sure that a client that cannot reach the server
// returns an error when its identity expires, so that the service manager starts it again.
func TestPingUntilUpReturnsWhenIdentityExpires(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		id, err := loadIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeEnrollment{ca: ca, states: []api.EnrollmentState{api.EnrollmentState_ENROLLMENT_STATE_APPROVED}}
		if err = enroll(t.Context(), fake, id, enrollment{hostname: "web1"}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		fake.lifetime = time.Hour
		res, err := fake.RenewIdentity(t.Context(), &api.RenewIdentityRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if err = id.setCertificate(res.GetIdentityCertificate()); err != nil {
			t.Fatal(err)
		}
		err = pingUntilUp(t.Context(), downIssuer{}, id, newReconcileSchedule(), slog.New(slog.DiscardHandler))
		if err == nil {
			t.Fatal("pingUntilUp returned nil, want an error after the identity expired")
		}
		if id.valid(time.Now()) {
			t.Error("pingUntilUp returned before the identity expired")
		}
	})
}

// TestExpiredIdentitySendsNoCertificate makes sure that a machine with an expired identity can
// finish the TLS handshake of the server. The server rejects an expired client certificate, so
// the client sends none and can enroll again with the same key.
func TestExpiredIdentitySendsNoCertificate(t *testing.T) {
	t.Parallel()
	ca := testIdentityCA(t)
	id, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.Sign(id.key.Public(), "web1", -time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = id.setCertificate(der); err != nil {
		t.Fatal(err)
	}
	machineID := id.id

	serverKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"server.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, serverTemplate, &serverKey.PublicKey, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	serverLeaf, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(serverLeaf)

	// This is the configuration of serverTLSConfig in pkg/server.
	serverConf := identity.TLSConfig()
	serverConf.Certificates = []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}}
	serverConf.ClientAuth = tls.VerifyClientCertIfGiven
	serverConf.ClientCAs = ca.Pool()
	clientConf := identity.TLSConfig()
	clientConf.RootCAs = roots
	clientConf.ServerName = "server.test"
	clientConf.GetClientCertificate = id.clientCertificate

	serverSide, clientSide := net.Pipe()
	deadline := time.Now().Add(10 * time.Second) // A failed handshake must not hang the test.
	_ = serverSide.SetDeadline(deadline)
	_ = clientSide.SetDeadline(deadline)
	server := tls.Server(serverSide, serverConf)
	handshake := make(chan error, 1)
	go func() {
		handshake <- server.Handshake()
		server.Close()
	}()
	conn := tls.Client(clientSide, clientConf)
	defer conn.Close()
	if err = conn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err = <-handshake; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if n := len(server.ConnectionState().PeerCertificates); n != 0 {
		t.Errorf("the server got %d client certificates, want none", n)
	}
	if id.id != machineID {
		t.Error("the machine ID changed")
	}
}

// TestReadEnrollmentKey makes sure that a missing file gives a warning and no key, and that an
// unreadable file gives an error.
func TestReadEnrollmentKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		name    string
		path    string
		want    string
		warning bool
		wantErr bool
	}{
		{name: "unset", path: ""},
		{name: "missing", path: filepath.Join(dir, "removed"), warning: true},
		{name: "empty", path: write("empty", " \n")},
		{name: "key", path: write("key", "secret\n"), want: "secret"},
		{name: "unreadable", path: dir, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs strings.Builder
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			key, err := readEnrollmentKey(t.Context(), tt.path, logger)
			if (err != nil) != tt.wantErr || key != tt.want {
				t.Fatalf("readEnrollmentKey = %q, %v, want %q, error %v", key, err, tt.want, tt.wantErr)
			}
			if warned := strings.Contains(logs.String(), "level=WARN"); warned != tt.warning {
				t.Errorf("warning = %v, want %v (log %q)", warned, tt.warning, logs.String())
			}
		})
	}
}
