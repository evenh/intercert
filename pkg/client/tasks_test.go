package client

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func TestWatchRenewalsReconnectsAfterEOF(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		jobs := make(chan certReq, 4)
		client := &renewalTestClient{}
		go watchRenewals(
			ctx,
			[]string{"example.com"},
			client,
			jobs,
			emptyDelivery().metrics.stream,
			slog.New(slog.DiscardHandler),
		)
		synctest.Wait()
		if client.calls.Load() != 1 || len(jobs) != 0 {
			t.Fatalf("expected disconnect on first subscription, got %d calls and %d jobs", client.calls.Load(), len(jobs))
		}
		time.Sleep(renewalReconnectDelay)
		synctest.Wait()
		if client.calls.Load() != 2 || len(jobs) != 2 {
			t.Fatalf("expected a reconcile and a renewal after reconnect, got %d calls and %d jobs", client.calls.Load(), len(jobs))
		}
		// The reconcile gets a certificate that the server renewed while the stream was down.
		renewals := 0
		for range 2 {
			job := <-jobs
			if job.DNSName != "example.com" {
				t.Fatalf("unexpected job %+v", job)
			}
			if job.Renewal {
				renewals++
			}
		}
		if renewals != 1 {
			t.Fatalf("got %d renewal jobs, want 1 and one reconcile job", renewals)
		}
	})
}

type renewalTestClient struct {
	api.CertificateIssuerServiceClient

	calls atomic.Int32
}

func (c *renewalTestClient) OnCertificateRenewal(
	context.Context,
	*api.OnCertificateRenewalRequest,
	...grpc.CallOption,
) (api.CertificateIssuerService_OnCertificateRenewalClient, error) {
	return &renewalTestStream{hasEvent: c.calls.Add(1) == 2}, nil
}

type renewalTestStream struct {
	api.CertificateIssuerService_OnCertificateRenewalClient

	hasEvent bool
}

func (*renewalTestStream) Header() (metadata.MD, error) { return metadata.MD{}, nil }

func (s *renewalTestStream) Recv() (*api.OnCertificateRenewalResponse, error) {
	if s.hasEvent {
		s.hasEvent = false
		return &api.OnCertificateRenewalResponse{DnsName: "example.com"}, nil
	}
	return nil, io.EOF
}
