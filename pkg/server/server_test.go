package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
)

func TestServeStopsWithOpenRenewalStream(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The interceptor gives each stream a machine, as the authenticator does.
	s := grpc.NewServer(grpc.StreamInterceptor(
		func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			return handler(srv, &authenticatedStream{ss, withMachine(ss.Context(), store.Machine{ID: "m1"})})
		}))
	api.RegisterCertificateIssuerServiceServer(s, &IssuerService{
		renewals: &renewalSubscriptions{},
		logger:   slog.New(slog.DiscardHandler),
		policy:   allowAll(),
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, s, ln, 100*time.Millisecond) }()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := api.NewCertificateIssuerServiceClient(conn).
		OnCertificateRenewal(t.Context(), &api.OnCertificateRenewalRequest{DnsNames: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Header(); err != nil { // the stream is established on the server
		t.Fatal(err)
	}

	cancel()
	select {
	case err = <-done:
		if err != nil {
			t.Fatalf("serve returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after shutdown with an open stream")
	}
}

// TestRecoveryTurnsPanicIntoError makes sure that a panic in a handler gives Internal and does
// not stop the replica.
func TestRecoveryTurnsPanicIntoError(t *testing.T) {
	t.Parallel()
	r := recovery{logger: slog.New(slog.DiscardHandler)}
	_, err := r.unary(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: "/test"}, func(context.Context, any) (any, error) {
		panic("bad input")
	})
	if status.Code(err) != codes.Internal {
		t.Errorf("unary = %v, want Internal", err)
	}
}

// TestWaitingTakesQueueOnce makes sure that a stream takes all events that wait, without
// duplicates, so that a reconcile reads the policy once.
func TestWaitingTakesQueueOnce(t *testing.T) {
	t.Parallel()
	events := make(chan *api.OnCertificateRenewalResponse, 4)
	for _, name := range []string{"b", "a", "b"} {
		events <- &api.OnCertificateRenewalResponse{DnsName: name}
	}
	close(events)
	batch, open := waiting(events, &api.OnCertificateRenewalResponse{DnsName: "a"}, true)
	if open || len(batch) != 2 || batch[0].GetDnsName() != "a" || batch[1].GetDnsName() != "b" {
		t.Errorf("waiting = %v, open %v, want a and b, closed", batch, open)
	}
}

// TestObtainUntilReadyCapsLongPause makes sure that the first order comes after store.PauseBase
// and not after a long pause, so that the function sees a pause that an administrator removed.
func TestObtainUntilReadyCapsLongPause(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var first time.Duration
		obtainUntilReady(t.Context(), func() bool { return first != 0 },
			func(context.Context) time.Duration { return 10 * store.PauseBase },
			func(context.Context) error {
				first = time.Since(start)
				return nil
			}, slog.New(slog.DiscardHandler))
		if first != store.PauseBase {
			t.Errorf("first obtain after %v, want %v", first, store.PauseBase)
		}
	})
}

// TestObtainUntilReady makes sure that the server orders its certificate again after a failure,
// and stops when it has the certificate.
func TestObtainUntilReady(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		have := false
		start := time.Now()
		obtainUntilReady(t.Context(), func() bool { return have },
			func(context.Context) time.Duration { return store.PauseBase },
			func(context.Context) error {
				calls++
				if calls < 3 {
					return errors.New("paused")
				}
				have = true
				return nil
			}, slog.New(slog.DiscardHandler))
		if calls != 3 || time.Since(start) != 3*store.PauseBase {
			t.Errorf("obtain calls = %d after %v, want 3 after %v", calls, time.Since(start), 3*store.PauseBase)
		}
	})
}
