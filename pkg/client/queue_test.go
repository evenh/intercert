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

func TestWorkerContinuesAfterExhaustingRetries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		jobs := make(chan certReq, 1)
		jobs <- certReq{DNSName: "first.example.com"}
		calls := make(chan issueCall)
		go runCertWorker(ctx, jobs, &failingIssuer{calls: calls}, emptyDelivery(), slog.New(slog.DiscardHandler))

		first := <-calls
		jobs <- certReq{DNSName: "next.example.com"}
		previous := first.at
		for delay := issueRetryDelay; delay < issueRetryDelay<<(maxAttempts-1); delay *= 2 {
			call := <-calls
			if call.name != first.name || call.at.Sub(previous) != delay {
				t.Fatalf("expected retry for %s after %s, got %+v", first.name, delay, call)
			}
			previous = call.at
		}
		if next := <-calls; next.name != "next.example.com" {
			t.Fatalf("the worker did not continue to the next job: %+v", next)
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
			jobs := make(chan certReq, 2)
			jobs <- certReq{DNSName: "first.example.com"}
			jobs <- certReq{DNSName: "next.example.com"}
			calls := make(chan issueCall)
			issuer := &failingIssuer{calls: calls, err: status.Error(code, "policy")}
			go runCertWorker(ctx, jobs, issuer, emptyDelivery(), slog.New(slog.DiscardHandler))
			first := <-calls
			if next := <-calls; next.name != "next.example.com" || next.at != first.at {
				t.Fatalf("%v: the worker retried %s, want the next job at once: %+v", code, first.name, next)
			}
		})
	}
}

func TestWorkerCancelsDuringRetryBackoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		jobs := make(chan certReq, 1)
		jobs <- certReq{DNSName: "example.com"}
		calls := make(chan issueCall)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runCertWorker(ctx, jobs, &failingIssuer{calls: calls}, emptyDelivery(), slog.New(slog.DiscardHandler))
		}()
		first := <-calls
		synctest.Wait()
		cancel()
		<-done
		if time.Since(first.at) != 0 {
			t.Fatal("worker waited for the backoff before shutting down")
		}
	})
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

func (f *failingIssuer) IssueCert(
	ctx context.Context,
	req *api.IssueCertRequest,
	_ ...grpc.CallOption,
) (*api.IssueCertResponse, error) {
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
