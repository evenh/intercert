package client

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

func TestClientWaitsForActiveRPCsDuringShutdown(t *testing.T) {
	t.Parallel()
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Domains: []string{"example.com"}})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := &shutdownTestClient{
			issueStarted: make(chan struct{}), issueStopped: make(chan struct{}),
			streamStarted: make(chan struct{}), streamStopped: make(chan struct{}),
		}
		done := make(chan struct{})
		go func() {
			runClient(ctx, client, d, slog.New(slog.DiscardHandler))
			close(done)
		}()
		<-client.issueStarted
		<-client.streamStarted
		cancel()
		<-done
		select {
		case <-client.issueStopped:
		default:
			t.Fatal("client returned before the issuance RPC stopped")
		}
		select {
		case <-client.streamStopped:
		default:
			t.Fatal("client returned before the renewal stream stopped")
		}
	})
}

func TestPingHasDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if err := pingServer(t.Context(), &shutdownTestClient{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ping returned %v", err)
		}
		if elapsed := time.Since(start); elapsed != pingTimeout {
			t.Fatalf("ping ran for %s, want %s", elapsed, pingTimeout)
		}
	})
}

type shutdownTestClient struct {
	api.CertificateIssuerServiceClient

	issueStarted  chan struct{}
	issueStopped  chan struct{}
	streamStarted chan struct{}
	streamStopped chan struct{}
}

func (c *shutdownTestClient) IssueCert(
	ctx context.Context,
	_ *api.IssueCertRequest,
	_ ...grpc.CallOption,
) (*api.IssueCertResponse, error) {
	close(c.issueStarted)
	<-ctx.Done()
	close(c.issueStopped)
	return nil, ctx.Err()
}

func (c *shutdownTestClient) OnCertificateRenewal(
	ctx context.Context,
	_ *api.OnCertificateRenewalRequest,
	_ ...grpc.CallOption,
) (api.CertificateIssuerService_OnCertificateRenewalClient, error) {
	return &shutdownTestStream{ctx: ctx, started: c.streamStarted, stopped: c.streamStopped}, nil
}

func (c *shutdownTestClient) Ping(
	ctx context.Context,
	_ *api.PingRequest,
	_ ...grpc.CallOption,
) (*api.PingResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type shutdownTestStream struct {
	api.CertificateIssuerService_OnCertificateRenewalClient

	ctx     context.Context
	started chan struct{}
	stopped chan struct{}
}

func (s *shutdownTestStream) Recv() (*api.OnCertificateRenewalResponse, error) {
	close(s.started)
	<-s.ctx.Done()
	close(s.stopped)
	return nil, s.ctx.Err()
}
