package client

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// startWorker starts a worker with a failing issuer and a retry period of period. It returns
// the queue and the calls to the issuer.
func startWorker(ctx context.Context, period time.Duration, err error) (chan certReq, <-chan issueCall) {
	jobs := make(chan certReq, certificateQueueSize)
	calls := make(chan issueCall)
	go runCertWorker(ctx, jobs, &failingIssuer{calls: calls, err: err}, emptyDelivery(), newRetries(period, jobs), slog.New(slog.DiscardHandler))
	return jobs, calls
}

// TestRetriesUntilTheEndOfThePeriod makes sure that the delay doubles and that the retries
// stop after the retry period. The worker continues with other jobs in the meantime.
func TestRetriesUntilTheEndOfThePeriod(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		jobs, calls := startWorker(ctx, 10*time.Second, nil)
		start := time.Now()
		jobs <- certReq{DNSName: "first.example.com"}
		// The first call fails at 0 s. The retries come at 1, 3, 7 and 15 s. At 15 s the period
		// of 10 s has ended, so no retry follows.
		for _, at := range []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second} {
			call := <-calls
			if call.name != "first.example.com" || call.at.Sub(start) != at {
				t.Fatalf("got %s at %s, want first.example.com at %s", call.name, call.at.Sub(start), at)
			}
		}
		synctest.Wait()
		jobs <- certReq{DNSName: "next.example.com"}
		if next := <-calls; next.name != "next.example.com" || next.at.Sub(start) != 15*time.Second {
			t.Fatalf("got %s at %s, want next.example.com at once", next.name, next.at.Sub(start))
		}
	})
}

// TestScheduledRetrySkipsOtherJobs makes sure that a reconcile does not ask for a name that has
// a scheduled retry.
func TestScheduledRetrySkipsOtherJobs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		jobs, calls := startWorker(ctx, time.Hour, nil)
		start := time.Now()
		jobs <- certReq{DNSName: "example.com"}
		<-calls
		synctest.Wait()
		jobs <- certReq{DNSName: "example.com"}
		if call := <-calls; call.at.Sub(start) != issueRetryDelay {
			t.Fatalf("second call at %s, want the scheduled retry at %s", call.at.Sub(start), issueRetryDelay)
		}
	})
}

// TestWorkerDoesNotRetryPolicyDecisions makes sure that the worker goes to the next job at once
// when the policy keeps a name pending or denies it.
func TestWorkerDoesNotRetryPolicyDecisions(t *testing.T) {
	t.Parallel()
	for _, code := range []codes.Code{codes.FailedPrecondition, codes.PermissionDenied} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			jobs, calls := startWorker(ctx, time.Hour, status.Error(code, "policy"))
			jobs <- certReq{DNSName: "first.example.com"}
			jobs <- certReq{DNSName: "next.example.com"}
			first := <-calls
			if next := <-calls; next.name != "next.example.com" || next.at != first.at {
				t.Fatalf("%v: the worker retried %s, want the next job at once: %+v", code, first.name, next)
			}
		})
	}
}

type issueCall struct {
	name string
	at   time.Time
}

type failingIssuer struct {
	api.CertificateIssuerServiceClient

	calls chan<- issueCall
	err   error // The error of each call. If nil, the error tells that the issuer is unavailable.
}

func (f *failingIssuer) IssueCert(ctx context.Context, req *api.IssueCertRequest, _ ...grpc.CallOption) (*api.IssueCertResponse, error) {
	select {
	case f.calls <- issueCall{name: req.GetDnsName(), at: time.Now()}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if f.err != nil {
		return nil, f.err
	}
	return nil, errors.New("issuer unavailable")
}
