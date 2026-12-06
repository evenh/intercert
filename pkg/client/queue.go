package client

import (
	"context"
	"log/slog"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	maxAttempts     = 5
	issuanceTimeout = 15 * time.Minute
	issueRetryDelay = time.Second
)

// jobQueue holds all active jobs.
var jobQueue = make(chan certReq, 10)

type certReq struct {
	DNSName string
	Renewal bool
}

// NewCertReq constructs a certificate request.
func NewCertReq(dnsName string, renewal bool) certReq {
	return certReq{DNSName: dnsName, Renewal: renewal}
}

// Submit adds a job to the queue for processing.
func (r certReq) Submit() {
	logger.With("subsystem", "queue").Info("submitting job", "dns_name", r.DNSName, "renewal", r.Renewal)
	jobQueue <- r
}

// CertWorker processes the shared certificate queue.
func CertWorker(id int, client api.CertificateIssuerServiceClient, storage *CertStorage, logger *slog.Logger) {
	runCertWorker(context.Background(), jobQueue, client, storage, logger.With("worker_id", id))
}

func runCertWorker(ctx context.Context, jobs <-chan certReq, client api.CertificateIssuerServiceClient, storage *CertStorage, log *slog.Logger) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-jobs:
			if !ok {
				return
			}
			processCertRequest(ctx, job, client, storage, log.With("dns_name", job.DNSName, "renewal", job.Renewal))
		}
	}
}

func processCertRequest(ctx context.Context, job certReq, client api.CertificateIssuerServiceClient, storage *CertStorage, log *slog.Logger) {
	request := &api.IssueCertRequest{DnsName: job.DNSName}
	delay := issueRetryDelay
	for attempt := 1; attempt <= maxAttempts && ctx.Err() == nil; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, issuanceTimeout)
		response, err := client.IssueCert(attemptCtx, request)
		cancel()
		if err == nil {
			if err := storage.Store(job.DNSName, response); err != nil {
				log.Warn("could not write certificate data", "error", err)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		if attempt == maxAttempts {
			log.Warn("certificate request exhausted its retries", "attempts", attempt, "error", err)
			return
		}
		log.Warn("certificate request failed, retrying", "attempt", attempt, "delay", delay, "error", err)
		if !waitForRetry(ctx, delay) {
			return
		}
		delay *= 2
	}
}
