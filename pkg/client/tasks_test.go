package client

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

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
			make(chan certReq, 4),
			func() { reconcileCertificates(ctx, []string{"example.com"}, jobs) },
			emptyDelivery().metrics.stream,
			slog.New(slog.DiscardHandler),
		)
		synctest.Wait()
		// The first connection also reconciles, so that no renewal falls between a reconcile and
		// the subscription.
		if client.calls.Load() != 1 || len(jobs) != 1 {
			t.Fatalf("expected a reconcile on the first subscription, got %d calls and %d jobs", client.calls.Load(), len(jobs))
		}
		time.Sleep(renewalReconnectFirst)
		synctest.Wait()
		if client.calls.Load() != 2 || len(jobs) != 3 {
			t.Fatalf("expected a reconcile and a renewal after reconnect, got %d calls and %d jobs", client.calls.Load(), len(jobs))
		}
		// The reconcile gets a certificate that the server renewed while the stream was down.
		renewals := 0
		for range 3 {
			job := <-jobs
			if job.DNSName != "example.com" {
				t.Fatalf("unexpected job %+v", job)
			}
			if job.Renewal {
				renewals++
			}
		}
		if renewals != 1 {
			t.Fatalf("got %d renewal jobs, want 1 and two reconcile jobs", renewals)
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

// TestReconcileScheduleFollowsServer makes sure that the client waits for the interval of the
// server, that a new interval starts a new wait, and that an interval outside the limits does not
// pass. The wait is random in the last tenth of the interval.
func TestReconcileScheduleFollowsServer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		s := newReconcileSchedule()
		var runs atomic.Int32
		done := make(chan struct{})
		go func() { defer close(done); s.run(ctx, func() { runs.Add(1) }, func() {}) }()

		time.Sleep(defaultReconcileInterval*9/10 - time.Second)
		synctest.Wait()
		if runs.Load() != 0 {
			t.Fatalf("%d runs before the default interval", runs.Load())
		}
		s.set(600) // Ten minutes: the wait starts again.
		time.Sleep(9*time.Minute - time.Second)
		synctest.Wait()
		if runs.Load() != 0 {
			t.Fatalf("%d runs before the new interval", runs.Load())
		}
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if runs.Load() != 1 {
			t.Fatalf("%d runs after the new interval, want 1", runs.Load())
		}
		s.set(0) // The server did not tell: no change.
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if runs.Load() != 2 {
			t.Fatalf("%d runs, want 2", runs.Load())
		}
		s.set(1) // One second is less than the limit of 5 minutes.
		if got := s.get(); got != minReconcileInterval {
			t.Errorf("interval = %v, want the lower limit %v", got, minReconcileInterval)
		}
		s.set(1 << 40)
		if got := s.get(); got != maxReconcileInterval {
			t.Errorf("interval = %v, want the upper limit %v", got, maxReconcileInterval)
		}
		cancel()
		<-done
	})
}

// TestWatchRenewalsBacksOffWhenTheServerEndsTheStream makes sure that a server that accepts the
// stream and then ends it at once does not get a reconnect each second.
func TestWatchRenewalsBacksOffWhenTheServerEndsTheStream(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		client := &renewalTestClient{}
		go watchRenewals(ctx, []string{"example.com"}, client, make(chan certReq, 100), make(chan certReq, 4), func() {},
			emptyDelivery().metrics.stream, slog.New(slog.DiscardHandler))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		calls := client.calls.Load()
		cancel()
		synctest.Wait()
		if calls > 8 {
			t.Errorf("the client connected %d times in 30 seconds, want a growing delay", calls)
		}
	})
}

// rejectedStream is a stream that the server rejected with trailers only. Header returns no
// metadata and no error, as gRPC does then.
type rejectedStream struct {
	api.CertificateIssuerService_OnCertificateRenewalClient
}

func (rejectedStream) Header() (metadata.MD, error) { return nil, nil } //nolint:nilnil // gRPC returns this for a rejected call.

func (rejectedStream) Recv() (*api.OnCertificateRenewalResponse, error) {
	return nil, status.Error(codes.PermissionDenied, "the machine is not approved")
}

type rejectedClient struct {
	api.CertificateIssuerServiceClient
}

func (rejectedClient) OnCertificateRenewal(
	context.Context, *api.OnCertificateRenewalRequest, ...grpc.CallOption,
) (api.CertificateIssuerService_OnCertificateRenewalClient, error) {
	return rejectedStream{}, nil
}

// TestRejectedStreamDoesNotReconcile makes sure that a stream that the server rejected does not
// start a reconcile and does not show as connected.
func TestRejectedStreamDoesNotReconcile(t *testing.T) {
	t.Parallel()
	connected := prometheus.NewGauge(prometheus.GaugeOpts{Name: "test_connected", Help: "A test gauge."})
	reconciles := 0
	subscribed, err := receiveRenewals(t.Context(), []string{"example.com"}, rejectedClient{},
		make(chan certReq, 1), make(chan certReq, 1), func() { reconciles++ }, connected, slog.New(slog.DiscardHandler))
	if subscribed || status.Code(err) != codes.PermissionDenied {
		t.Errorf("receiveRenewals = %v, %v, want false and PermissionDenied", subscribed, err)
	}
	if reconciles != 0 || testutil.ToFloat64(connected) != 0 {
		t.Errorf("reconciles = %d, connected = %v, want 0 and 0", reconciles, testutil.ToFloat64(connected))
	}
}
