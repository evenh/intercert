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

func pingServer(ctx context.Context, client api.CertificateIssuerServiceClient) error {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	_, err := client.Ping(ctx, &api.PingRequest{Msg: "ping"})
	return err
}

func watchRenewals(
	ctx context.Context,
	domains []string,
	client api.CertificateIssuerServiceClient,
	jobs chan<- certReq,
	log *slog.Logger,
) {
	for ctx.Err() == nil {
		err := receiveRenewals(ctx, domains, client, jobs, log)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, io.EOF) {
			log.WarnContext(ctx, "certificate renewal stream failed", "error", err)
		}
		if !waitForRetry(ctx, renewalReconnectDelay) {
			return
		}
	}
}

func receiveRenewals(
	ctx context.Context,
	domains []string,
	client api.CertificateIssuerServiceClient,
	jobs chan<- certReq,
	log *slog.Logger,
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.OnCertificateRenewal(ctx, &api.OnCertificateRenewalRequest{DnsNames: domains})
	if err != nil {
		return err
	}
	log.InfoContext(ctx, "listening for certificate renewal events")
	for {
		event, recvErr := stream.Recv()
		if recvErr != nil {
			return recvErr
		}
		select {
		case jobs <- certReq{DNSName: event.GetDnsName(), Renewal: true}:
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

func reconcileCertificates(ctx context.Context, storage *CertStorage, domains []string, jobs chan<- certReq) {
	now := time.Now()
	for _, domain := range domains {
		if ctx.Err() != nil {
			return
		}
		if storage.certificateNeedsRefresh(domain, now) {
			select {
			case jobs <- certReq{DNSName: domain}:
			case <-ctx.Done():
				return
			}
		}
	}
}
