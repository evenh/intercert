package client

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

const (
	reportTimeout   = time.Minute
	issuanceTimeout = 15 * time.Minute
	issueRetryDelay = time.Second
	maxRetryDelay   = time.Hour
)

type certReq struct {
	DNSName string
	Renewal bool
	CheckID string // If set, the job only checks the certificate and reports it.
	retry   bool   // The job is a scheduled retry.
}

// retries schedules the retries of failed certificate requests, with a delay that doubles up to
// maxRetryDelay. Each name has at most one scheduled retry. If a name fails for longer than
// period, the retries stop, and only the reconcile asks again.
type retries struct {
	period time.Duration
	jobs   chan<- certReq

	mu    sync.Mutex
	names map[string]*retryState
}

type retryState struct {
	first     time.Time     // The first failure of the retry period.
	delay     time.Duration // The delay before the next retry.
	scheduled bool
	timer     *time.Timer // The scheduled retry. Nil if none.
}

// stop cancels the scheduled retry.
func (s *retryState) stop() {
	if s.timer != nil {
		s.timer.Stop()
	}
}

func newRetries(period time.Duration, jobs chan<- certReq) *retries {
	return &retries{period: period, jobs: jobs, names: map[string]*retryState{}}
}

// skip tells if job must not run, because a retry of its name is scheduled. Only a reconcile
// waits for the retry. An event from the server has new data and runs at once. It also starts
// the delay again, because the cause of the failure can be gone.
func (r *retries) skip(job certReq) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.names[job.DNSName]
	switch {
	case s == nil:
		return false
	case job.retry:
		s.scheduled = false
		return false
	case job.Renewal:
		s.delay = issueRetryDelay
		return false
	default:
		return s.scheduled
	}
}

// resetAll forgets all retry periods, so that a manual reconcile asks again with the shortest
// delay also for a name whose retry period has ended.
func (r *retries) resetAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.names {
		s.stop()
	}
	clear(r.names)
}

// reset starts a new retry period for name after a success or a policy decision.
func (r *retries) reset(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.names[name]; s != nil {
		s.stop()
	}
	delete(r.names, name)
}

// schedule sends a retry of job to the queue after a delay. It returns the time of the retry,
// or false if the retry period of the name has ended.
func (r *retries) schedule(ctx context.Context, job certReq) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	s := r.names[job.DNSName]
	if s == nil {
		s = &retryState{first: now, delay: issueRetryDelay}
		r.names[job.DNSName] = s
	}
	if now.Sub(s.first) >= r.period {
		return time.Time{}, false
	}
	delay := s.delay
	s.delay = min(delay<<1, maxRetryDelay)
	s.scheduled = true
	retry := certReq{DNSName: job.DNSName, Renewal: job.Renewal, retry: true}
	s.stop() // A renewal event can fail while an older retry waits. Keep only the new retry.
	s.timer = time.AfterFunc(delay, func() {
		select {
		case r.jobs <- retry:
		case <-ctx.Done():
		}
	})
	return now.Add(delay), true
}

func runCertWorker(
	ctx context.Context,
	jobs <-chan certReq,
	client api.CertificateIssuerServiceClient,
	d *delivery,
	r *retries,
	log *slog.Logger,
) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-jobs:
			processCertRequest(ctx, job, client, d, r, log.With("dns_name", job.DNSName, "renewal", job.Renewal))
		}
	}
}

func processCertRequest(
	ctx context.Context,
	job certReq,
	client api.CertificateIssuerServiceClient,
	d *delivery,
	r *retries,
	log *slog.Logger,
) {
	if job.CheckID != "" {
		reportStatus(ctx, client, d, job.DNSName, job.CheckID, log)
		return
	}
	if requestCertificate(ctx, job, client, d, r, log) {
		reportStatus(ctx, client, d, job.DNSName, "", log)
	}
}

// requestCertificate returns true if the server gave a certificate and the worker must report status.
func requestCertificate(
	ctx context.Context,
	job certReq,
	client api.CertificateIssuerServiceClient,
	d *delivery,
	r *retries,
	log *slog.Logger,
) bool {
	if cert := d.certs[config.NormalizeName(job.DNSName)]; cert != nil {
		select {
		case cert.request <- struct{}{}:
			defer func() { <-cert.request }()
		case <-ctx.Done():
			return false
		}
	}
	if ctx.Err() != nil {
		return false
	}
	if r.skip(job) {
		log.DebugContext(ctx, "a retry of the certificate request is scheduled")
		return false
	}
	// The server can need minutes for a DNS-01 challenge. The two messages show the progress.
	log.InfoContext(ctx, "requesting the certificate from the server")
	start := time.Now()
	attemptCtx, cancel := context.WithTimeout(ctx, issuanceTimeout)
	response, err := client.IssueCert(attemptCtx, &api.IssueCertRequest{DnsName: job.DNSName})
	cancel()
	d.metrics.requests.WithLabelValues(status.Code(err).String()).Inc()
	if err == nil {
		log.InfoContext(ctx, "received the certificate from the server", "duration", time.Since(start).Round(time.Millisecond))
		deliverOrRetry(ctx, job, response, d, r, log)
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	// A retry cannot change a decision of the policy. The reconcile asks again.
	if code := status.Code(err); code == codes.FailedPrecondition || code == codes.PermissionDenied {
		r.reset(job.DNSName)
		log.WarnContext(ctx, "the server does not allow the certificate now", "error", err)
		return false
	}
	next, ok := r.schedule(ctx, job)
	if !ok {
		log.WarnContext(ctx, "the certificate request failed and the retry period has ended, the reconcile asks again",
			"retry_period", r.period, "error", err)
		return false
	}
	log.WarnContext(ctx, "the certificate request failed, the client will try again", "next_attempt", next.Round(time.Second), "error", err)
	return false
}

// deliverOrRetry delivers the certificate. If the delivery fails, for example because a file is
// not writable or a hook fails, it schedules a retry with the same delay as a failed request.
// The retry asks the server again, which gives the stored certificate. A success starts a new
// retry period.
func deliverOrRetry(ctx context.Context, job certReq, response *api.IssueCertResponse, d *delivery, r *retries, log *slog.Logger) {
	deliverErr := d.deliver(ctx, job.DNSName, response)
	if deliverErr == nil {
		r.reset(job.DNSName)
		return
	}
	next, ok := r.schedule(ctx, job)
	if !ok {
		log.WarnContext(ctx, "cannot deliver the certificate and the retry period has ended, the reconcile asks again",
			"retry_period", r.period, "error", deliverErr)
		return
	}
	log.WarnContext(ctx, "cannot deliver the certificate, the client will try again", "next_attempt", next.Round(time.Second), "error", deliverErr)
}

// reportStatus checks the certificate for name and reports its state to the server. checkID is
// the ID of the check request, or empty after a delivery.
func reportStatus(ctx context.Context, client api.CertificateIssuerServiceClient, d *delivery, name, checkID string, log *slog.Logger) {
	var st *api.CertificateStatus
	if checkID == "" {
		st = d.settledStatus(ctx, name) // After a delivery.
	} else {
		st = d.status(ctx, name)
	}
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	_, err := client.ReportStatus(ctx, &api.ReportStatusRequest{
		Statuses: []*api.CertificateStatus{st}, CheckId: checkID,
	})
	switch {
	case err != nil:
		log.WarnContext(ctx, "cannot report the status of the certificate", "error", err)
	case st.GetCheckError() != "":
		log.WarnContext(ctx, "the check of the certificate failed", "address", st.GetCheckAddress(), "error", st.GetCheckError())
	}
}
