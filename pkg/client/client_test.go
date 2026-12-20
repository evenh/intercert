package client

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

func TestClientWaitsForActiveRPCsDuringShutdown(t *testing.T) {
	t.Parallel()
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{
		pemCertificate(t.TempDir(), "example.com", "example.com"),
	}})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := &shutdownTestClient{
			issueStarted: make(chan struct{}), issueStopped: make(chan struct{}),
			streamStarted: make(chan struct{}), streamStopped: make(chan struct{}),
		}
		done := make(chan struct{})
		go func() {
			runClient(ctx, client, d, newReconcileSchedule(), time.Hour, slog.New(slog.DiscardHandler))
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
		if err := pingServer(t.Context(), &shutdownTestClient{}, newReconcileSchedule()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ping returned %v", err)
		}
		if elapsed := time.Since(start); elapsed != pingTimeout {
			t.Fatalf("ping ran for %s, want %s", elapsed, pingTimeout)
		}
	})
}

type shutdownTestClient struct {
	api.CertificateIssuerServiceClient

	// The startup reconcile and the reconcile of the stream both ask for the name, so IssueCert
	// runs more than once. Each channel closes once.
	issueStarted  chan struct{}
	issueStopped  chan struct{}
	streamStarted chan struct{}
	streamStopped chan struct{}
	started       sync.Once
	stopped       sync.Once
}

func (c *shutdownTestClient) IssueCert(ctx context.Context, _ *api.IssueCertRequest, _ ...grpc.CallOption) (*api.IssueCertResponse, error) {
	c.started.Do(func() { close(c.issueStarted) })
	<-ctx.Done()
	c.stopped.Do(func() { close(c.issueStopped) })
	return nil, ctx.Err()
}

func (c *shutdownTestClient) OnCertificateRenewal(
	ctx context.Context,
	_ *api.OnCertificateRenewalRequest,
	_ ...grpc.CallOption,
) (api.CertificateIssuerService_OnCertificateRenewalClient, error) {
	return &shutdownTestStream{ctx: ctx, started: c.streamStarted, stopped: c.streamStopped}, nil
}

func (c *shutdownTestClient) Ping(ctx context.Context, _ *api.PingRequest, _ ...grpc.CallOption) (*api.PingResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type shutdownTestStream struct {
	api.CertificateIssuerService_OnCertificateRenewalClient

	ctx     context.Context
	started chan struct{}
	stopped chan struct{}
}

func (*shutdownTestStream) Header() (metadata.MD, error) { return metadata.MD{}, nil }

func (s *shutdownTestStream) Recv() (*api.OnCertificateRenewalResponse, error) {
	close(s.started)
	<-s.ctx.Done()
	close(s.stopped)
	return nil, s.ctx.Err()
}

// reportTestClient records the status reports.
type reportTestClient struct {
	api.CertificateIssuerServiceClient

	reports []*api.ReportStatusRequest
}

func (c *reportTestClient) ReportStatus(_ context.Context, req *api.ReportStatusRequest, _ ...grpc.CallOption) (*api.ReportStatusResponse, error) {
	c.reports = append(c.reports, req)
	return &api.ReportStatusResponse{}, nil
}

// TestCheckRequest makes sure that a check request from the stream reports the status with
// the check ID and does not ask for a certificate.
func TestCheckRequest(t *testing.T) {
	t.Parallel()
	d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{
		pemCertificate(t.TempDir(), "example.com", "example.com"),
	}})
	client := &reportTestClient{} // IssueCert is not implemented, so a call panics.
	processCertRequest(t.Context(), certReq{DNSName: "example.com", CheckID: "c1"}, client, d, nil, slog.New(slog.DiscardHandler))
	if len(client.reports) != 1 || client.reports[0].GetCheckId() != "c1" ||
		client.reports[0].GetStatuses()[0].GetDnsName() != "example.com" {
		t.Fatalf("reports = %v, want one report for the check", client.reports)
	}
}

// TestNoCertificates makes sure that a configuration without certificates is valid. The client
// keeps its renewal stream and does not ask for a certificate.
func TestNoCertificates(t *testing.T) {
	t.Parallel()
	cfg := &config.ClientConfig{Server: "intercert.example.com:6300", Storage: t.TempDir(), RetryPeriod: time.Minute}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("validateConfig returned %v", err)
	}
	d := newTestDelivery(t, cfg)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := &shutdownTestClient{
			issueStarted: make(chan struct{}), issueStopped: make(chan struct{}),
			streamStarted: make(chan struct{}), streamStopped: make(chan struct{}),
		}
		done := make(chan struct{})
		go func() {
			runClient(ctx, client, d, newReconcileSchedule(), time.Hour, slog.New(slog.DiscardHandler))
			close(done)
		}()
		<-client.streamStarted
		synctest.Wait()
		select {
		case <-client.issueStarted:
			t.Fatal("the client asked for a certificate")
		default:
		}
		cancel()
		<-done
	})
}
