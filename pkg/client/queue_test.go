package client

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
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

// TestRenewalEventSkipsTheBackoff makes sure that an event from the server runs at once and
// does not wait for a scheduled retry, and that it starts the delay again.
func TestRenewalEventSkipsTheBackoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		jobs, calls := startWorker(ctx, time.Hour, nil)
		start := time.Now()
		jobs <- certReq{DNSName: "example.com"}
		<-calls
		synctest.Wait()
		jobs <- certReq{DNSName: "example.com", Renewal: true}
		if call := <-calls; call.at != start {
			t.Fatalf("the event ran at %s, want at once", call.at.Sub(start))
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

// TestWorkerRetriesAFailedDelivery makes sure that a failed delivery gets the same retries as a
// failed request, that the delay does not start again at each retry, and that a success stops
// the retries.
func TestWorkerRetriesAFailedDelivery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// The output directory is below a file, so the first deliveries fail.
		blocker := filepath.Join(t.TempDir(), "blocker")
		if err := os.WriteFile(blocker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		d := newTestDelivery(t, &config.ClientConfig{Storage: t.TempDir(), Certificates: []config.Certificate{
			pemCertificate(filepath.Join(blocker, "out"), "example.com", "example.com"),
		}})
		now := time.Now()
		calls := make(chan issueCall)
		issuer := &issuingIssuer{calls: calls, response: testCertificate(t, now, now.Add(48*time.Hour))}
		jobs := make(chan certReq, certificateQueueSize)
		go runCertWorker(ctx, jobs, issuer, d, newRetries(time.Hour, jobs), slog.New(slog.DiscardHandler))

		start := time.Now()
		jobs <- certReq{DNSName: "example.com"}
		// The calls come at 0, 1 and 3 s. The first two deliveries fail. After the second failure,
		// the writes work again, so the third delivery works.
		for i, at := range []time.Duration{0, time.Second, 3 * time.Second} {
			call := <-calls
			if call.at.Sub(start) != at {
				t.Fatalf("call %d at %s, want %s", i, call.at.Sub(start), at)
			}
			if i == 1 {
				synctest.Wait() // The worker has finished the failed delivery.
				if err := os.Remove(blocker); err != nil {
					t.Fatal(err)
				}
			}
		}
		synctest.Wait()
		select {
		case call := <-calls:
			t.Fatalf("a retry came at %s after the delivery worked", call.at.Sub(start))
		case <-time.After(time.Hour):
		}
	})
}

// issuingIssuer gives the same certificate for each request.
type issuingIssuer struct {
	api.CertificateIssuerServiceClient

	calls    chan<- issueCall
	response *api.IssueCertResponse
}

func (i *issuingIssuer) IssueCert(ctx context.Context, req *api.IssueCertRequest, _ ...grpc.CallOption) (*api.IssueCertResponse, error) {
	select {
	case i.calls <- issueCall{name: req.GetDnsName(), at: time.Now()}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return i.response, nil
}

func (*issuingIssuer) ReportStatus(context.Context, *api.ReportStatusRequest, ...grpc.CallOption) (*api.ReportStatusResponse, error) {
	return nil, status.Error(codes.Unimplemented, "no status reports in this test")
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

// TestScheduleKeepsOneRetryForEachName makes sure that a new retry replaces the older timer of the
// same name, so that the server does not get the same request twice.
func TestScheduleKeepsOneRetryForEachName(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		jobs := make(chan certReq, 4)
		r := newRetries(time.Hour, jobs)
		job := certReq{DNSName: "example.com", Renewal: true}
		r.schedule(t.Context(), job)
		r.schedule(t.Context(), job)
		time.Sleep(maxRetryDelay + time.Second)
		synctest.Wait()
		if len(jobs) != 1 {
			t.Fatalf("%d retries are queued, want 1", len(jobs))
		}
		r.schedule(t.Context(), job)
		r.reset("example.com")
		time.Sleep(maxRetryDelay + time.Second)
		synctest.Wait()
		if len(jobs) != 1 {
			t.Fatalf("%d retries are queued after a reset, want the 1 from before", len(jobs))
		}
	})
}

func TestWorkerSerializesRequestsForTheSameName(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dir := t.TempDir()
		d := newTestDelivery(t, &config.ClientConfig{Storage: dir, Certificates: []config.Certificate{
			pemCertificate(dir, "example.com", "example.com"),
		}})
		now := time.Now()
		firstCalls, secondCalls := make(chan issueCall), make(chan issueCall)
		first := &issuingIssuer{calls: firstCalls, response: testCertificate(t, now, now.Add(time.Hour))}
		second := &issuingIssuer{calls: secondCalls, response: testCertificate(t, now, now.Add(time.Hour))}
		r := newRetries(time.Hour, nil)
		logger := slog.New(slog.DiscardHandler)
		go processCertRequest(ctx, certReq{DNSName: "example.com"}, first, d, r, logger)
		synctest.Wait()
		go processCertRequest(ctx, certReq{DNSName: "example.com", Renewal: true}, second, d, r, logger)
		synctest.Wait()
		select {
		case <-secondCalls:
			t.Fatal("the renewal request ran before the first request completed")
		default:
		}
		<-firstCalls
		<-secondCalls
		synctest.Wait()
		data, err := os.ReadFile(filepath.Join(dir, "example.com.cer"))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != second.response.GetCertificate() {
			t.Fatal("the output does not contain the renewed certificate")
		}
	})
}
