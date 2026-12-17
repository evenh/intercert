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
	reportTimeout   = time.Minute
	issuanceTimeout = 15 * time.Minute
	issueRetryDelay = time.Second
)

type certReq struct {
	DNSName string
	Renewal bool
	CheckID string // If set, the job only checks the certificate and reports it.
}

func runCertWorker(ctx context.Context, jobs <-chan certReq, client api.CertificateIssuerServiceClient, d *delivery, log *slog.Logger) {
	for {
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

func processCertRequest(ctx context.Context, job certReq, client api.CertificateIssuerServiceClient, d *delivery, log *slog.Logger) {
	if job.CheckID != "" {
		reportStatus(ctx, client, d, job.DNSName, job.CheckID, log)
		return
	}
	request := &api.IssueCertRequest{DnsName: job.DNSName}
	delay := issueRetryDelay
	for attempt := 1; attempt <= maxAttempts && ctx.Err() == nil; attempt++ {
		// The server can need minutes for a DNS-01 challenge. The two messages show the progress.
		log.InfoContext(ctx, "requesting the certificate from the server", "attempt", attempt)
		start := time.Now()
		attemptCtx, cancel := context.WithTimeout(ctx, issuanceTimeout)
		response, err := client.IssueCert(attemptCtx, request)
		cancel()
		d.metrics.requests.WithLabelValues(status.Code(err).String()).Inc()
		if err == nil {
			log.InfoContext(ctx, "received the certificate from the server", "duration", time.Since(start).Round(time.Millisecond))
			if deliverErr := d.deliver(ctx, job.DNSName, response); deliverErr != nil {
				log.WarnContext(ctx, "cannot deliver the certificate", "error", deliverErr)
			}
			reportStatus(ctx, client, d, job.DNSName, "", log)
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
			log.WarnContext(ctx, "the certificate request failed after the last attempt", "attempts", attempt, "error", err)
			return
		}
		log.WarnContext(ctx, "the certificate request failed and the client will try again", "attempt", attempt, "delay", delay, "error", err)
		if !waitForRetry(ctx, delay) {
			return
		}
		delay *= 2
	}
}

// reportStatus checks the certificate for name and reports its state to the server. checkID is
// the ID of the check request, or empty after a delivery.
func reportStatus(ctx context.Context, client api.CertificateIssuerServiceClient, d *delivery, name, checkID string, log *slog.Logger) {
	st := d.status(ctx, name)
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	_, err := client.ReportStatus(ctx, &api.ReportStatusRequest{
		Statuses: []*api.CertificateStatus{st}, CheckId: checkID,
	})
	switch {
	case status.Code(err) == codes.Unimplemented:
		log.DebugContext(ctx, "the server does not take status reports")
	case err != nil:
		log.WarnContext(ctx, "cannot report the status of the certificate", "error", err)
	case st.GetCheckError() != "":
		log.WarnContext(ctx, "the check of the certificate failed", "address", st.GetCheckAddress(), "error", st.GetCheckError())
	}
}
