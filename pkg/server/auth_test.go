package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// fakeMachines is a lookup function over a map. It counts the lookups. It is safe for
// concurrent use.
type fakeMachines struct {
	mu       sync.Mutex
	machines map[string]store.Machine
	err      error
	lookups  int
	lastIP   string
}

func (f *fakeMachines) seen(_ context.Context, id, ip string) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	f.lastIP = ip
	if f.err != nil {
		return store.Machine{}, f.err
	}
	m, ok := f.machines[id]
	if !ok {
		return store.Machine{}, store.ErrMachineNotFound
	}
	return m, nil
}

// peerContext returns a context with a TLS peer. If cert is nil, the peer has no verified chain.
func peerContext(t *testing.T, cert *x509.Certificate) context.Context {
	t.Helper()
	var state tls.ConnectionState
	if cert != nil {
		state.VerifiedChains = [][]*x509.Certificate{{cert}}
	}
	return peer.NewContext(t.Context(), &peer.Peer{
		Addr:     &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
		AuthInfo: credentials.TLSInfo{State: state},
	})
}

// newMachineCert returns a machine certificate with a new P-384 key, and the machine ID.
func newMachineCert(t *testing.T, ca *identity.CA) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.Sign(key.Public(), "machine.example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.MachineID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, id
}

func TestAuthenticate(t *testing.T) {
	t.Parallel()
	ca := testCA(t)
	approved, approvedID := newMachineCert(t, ca)
	revoked, revokedID := newMachineCert(t, ca)
	unknown, _ := newMachineCert(t, ca)
	machines := map[string]store.Machine{
		approvedID: {ID: approvedID, Hostname: "a", State: store.MachineApproved},
		revokedID:  {ID: revokedID, Hostname: "r", State: store.MachineRevoked},
	}
	ping := api.CertificateIssuerService_Ping_FullMethodName

	tests := []struct {
		name   string
		ctx    context.Context //nolint:containedctx // Each case has its own peer.
		method string
		err    error
		want   codes.Code
	}{
		{"no peer", t.Context(), ping, nil, codes.Unauthenticated},
		{"no client certificate", peerContext(t, nil), ping, nil, codes.Unauthenticated},
		{"public method without certificate", peerContext(t, nil), healthpb.Health_Check_FullMethodName, nil, codes.OK},
		{"unknown machine", peerContext(t, unknown.Leaf), ping, nil, codes.Unauthenticated},
		{"revoked machine", peerContext(t, revoked.Leaf), ping, nil, codes.PermissionDenied},
		{"approved machine", peerContext(t, approved.Leaf), ping, nil, codes.OK},
		{"database error", peerContext(t, approved.Leaf), ping, errors.New("down"), codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeMachines{machines: machines, err: tt.err}
			a := newAuthenticator(fake.seen, slog.New(slog.DiscardHandler))
			ctx, err := a.authenticate(tt.ctx, tt.method)
			if got := status.Code(err); got != tt.want {
				t.Fatalf("authenticate error = %v, want code %v", err, tt.want)
			}
			if tt.want == codes.OK && tt.method == ping {
				if m, ok := machineFrom(ctx); !ok || m.ID != approvedID {
					t.Errorf("machineFrom = %+v, %v, want machine %s", m, ok, approvedID)
				}
			}
		})
	}
}

func TestAuthenticateCachesTheMachine(t *testing.T) {
	t.Parallel()
	ca := testCA(t)
	cert, id := newMachineCert(t, ca)
	synctest.Test(t, func(t *testing.T) {
		fake := &fakeMachines{machines: map[string]store.Machine{
			id: {ID: id, State: store.MachineApproved},
		}}
		a := newAuthenticator(fake.seen, slog.New(slog.DiscardHandler))
		ctx := peerContext(t, cert.Leaf)
		method := api.CertificateIssuerService_Ping_FullMethodName

		for range 3 {
			if _, err := a.authenticate(ctx, method); err != nil {
				t.Fatal(err)
			}
		}
		if fake.lookups != 1 {
			t.Fatalf("lookups = %d in the cache time, want 1", fake.lookups)
		}
		if fake.lastIP != "127.0.0.1" {
			t.Fatalf("recorded IP = %q, want 127.0.0.1", fake.lastIP)
		}

		// A revoke takes effect when the cache entry expires.
		fake.machines[id] = store.Machine{ID: id, State: store.MachineRevoked}
		time.Sleep(machineCacheTTL)
		if _, err := a.authenticate(ctx, method); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("authenticate after revoke = %v, want PermissionDenied", err)
		}
	})
}

func testCA(t *testing.T) *identity.CA {
	t.Helper()
	ca, err := identity.LoadOrCreateCA(t.Context(), &certmagic.FileStorage{Path: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return ca
}
