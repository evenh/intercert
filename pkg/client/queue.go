package client

import (
	"context"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	maxAttempts     = 5
	issuanceTimeout = 15 * time.Minute
	issueRetryDelay = time.Second
)

type certReq struct {
	DNSName string
	Renewal bool
}

func runCertWorker(
	ctx context.Context,
	jobs <-chan certReq,
	client api.CertificateIssuerServiceClient,
	d *delivery,
	log *slog.Logger,
) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-jobs:
			if !ok {
				return
			}
			processCertRequest(ctx, job, client, d, log.With("dns_name", job.DNSName, "renewal", job.Renewal))
		}
	}
}

func processCertRequest(
	ctx context.Context,
	job certReq,
	client api.CertificateIssuerServiceClient,
	d *delivery,
	log *slog.Logger,
) {
	request := &api.IssueCertRequest{DnsName: job.DNSName}
	delay := issueRetryDelay
	for attempt := 1; attempt <= maxAttempts && ctx.Err() == nil; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, issuanceTimeout)
		response, err := client.IssueCert(attemptCtx, request)
		cancel()
		d.metrics.requests.WithLabelValues(status.Code(err).String()).Inc()
		if err == nil {
			if deliverErr := d.deliver(ctx, job.DNSName, response); deliverErr != nil {
				log.WarnContext(ctx, "cannot deliver the certificate", "error", deliverErr)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		// A retry cannot change a decision of the policy. The hourly reconcile asks again.
		if code := status.Code(err); code == codes.FailedPrecondition || code == codes.PermissionDenied {
			log.WarnContext(ctx, "the server does not allow the certificate now", "error", err)
			return
		}
		if attempt == maxAttempts {
			log.WarnContext(
				ctx,
				"the certificate request failed after the last attempt",
				"attempts",
				attempt,
				"error",
				err,
			)
			return
		}
		log.WarnContext(
			ctx,
			"the certificate request failed and the client will try again",
			"attempt",
			attempt,
			"delay",
			delay,
			"error",
			err,
		)
		if !waitForRetry(ctx, delay) {
			return
		}
		delay *= 2
	}
}
