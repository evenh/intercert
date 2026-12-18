package client

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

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
	renewErr   error // If set, RenewIdentity returns it.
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
	e, err := f.next()
	return &api.GetEnrollmentResponse{Enrollment: e}, err
}

func (f *fakeEnrollment) RenewIdentity(context.Context, *api.RenewIdentityRequest, ...grpc.CallOption) (*api.RenewIdentityResponse, error) {
	if f.renewErr != nil {
		return nil, f.renewErr
	}
	der, err := f.ca.Sign(f.csr.PublicKey, f.csr.Subject.CommonName, 30*24*time.Hour)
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
