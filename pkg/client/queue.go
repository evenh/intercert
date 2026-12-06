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
)

// jobQueue holds all active jobs
var jobQueue = make(chan certReq, 10)

// certReq represents a certificate request
type certReq struct {
	DNSName  string
	Renewal  bool
	Attempts int
}

// NewCertReq constructs an instance of the certReq struct
func NewCertReq(dnsName string, renewal bool) certReq {
	return certReq{
		DNSName:  dnsName,
		Renewal:  renewal,
		Attempts: 0,
	}
}

// Submit a job to the queue for processing
func (r *certReq) Submit() {
	logger.With("subsystem", "queue").Info("submitting job", slog.String("dns_name", r.DNSName), slog.Bool("renewal", r.Renewal))
	jobQueue <- *r
}

// CertWorker is the actual worker routine that eats away from the queue
func CertWorker(id int, client api.CertificateIssuerServiceClient, storage *CertStorage, logger *slog.Logger) {
	for job := range jobQueue {
		jobLog := logger.With(
			slog.Int("worker_id", id),
			slog.String("dns_name", job.DNSName),
			slog.Bool("renewal", job.Renewal),
		)

		if job.Attempts >= maxAttempts {
			jobLog.Warn("max attempts reached, discarding job", slog.Int("attempts", job.Attempts))
			return
		}

		jobLog.Info("processing job")

		ctx, cancel := context.WithTimeout(context.Background(), issuanceTimeout)
		res, err := client.IssueCert(ctx, &api.IssueCertRequest{DnsName: job.DNSName})
		cancel()

		if err != nil {
			jobLog.Warn("encountered error while requesting cert", slog.Int("attempts", job.Attempts), slog.Any("error", err))
			job.Attempts++
			jobLog.Warn("increasing attempt counter to and re-queuing...", slog.Int("attempts", job.Attempts))
			jobQueue <- job
		} else {
			jobLog.Info("successfully fetched certs")
			err := storage.Store(job.DNSName, res)

			if err != nil {
				jobLog.Warn("could not write cert data – job and data discarded", slog.Any("error", err))
			}
		}
	}
}
