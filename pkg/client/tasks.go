package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	renewalReconnectDelay = 5 * time.Second
	refreshBefore         = 24 * time.Hour
)

func pingServer(client api.CertificateIssuerServiceClient) func() {
	return func() {
		_, err := client.Ping(context.Background(), &api.PingRequest{Msg: "ping"})
		if err != nil {
			logger.Warn("could not ping intercert host", "error", err)
		}
	}
}

func watchForEvents(domains []string, client api.CertificateIssuerServiceClient) func() {
	return func() {
		go watchRenewals(context.Background(), domains, client, jobQueue, logger)
	}
}

func watchRenewals(ctx context.Context, domains []string, client api.CertificateIssuerServiceClient, jobs chan<- certReq, log *slog.Logger) {
	for ctx.Err() == nil {
		err := receiveRenewals(ctx, domains, client, jobs, log)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, io.EOF) {
			log.Warn("certificate renewal stream failed", "error", err)
		}
		if !waitForRetry(ctx, renewalReconnectDelay) {
			return
		}
	}
}

func receiveRenewals(ctx context.Context, domains []string, client api.CertificateIssuerServiceClient, jobs chan<- certReq, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.OnCertificateRenewal(ctx, &api.OnCertificateRenewalRequest{DnsNames: domains})
	if err != nil {
		return err
	}
	log.Info("listening for certificate renewal events")
	for {
		event, err := stream.Recv()
		if err != nil {
			return err
		}
		select {
		case jobs <- NewCertReq(event.GetDnsName(), true):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func waitForRetry(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

// Ensure each configured certificate is present and has time left before expiry.
func ensureCertsFromConfig(storage *CertStorage, wantedDomains []string) func() {
	return func() {
		for _, domain := range wantedDomains {
			if storage.certificateNeedsRefresh(domain, time.Now()) {
				req := NewCertReq(domain, false)
				req.Submit()
			}
		}
	}
}
