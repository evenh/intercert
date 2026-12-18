package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	renewalReconnectDelay = 5 * time.Second
)

func pingServer(ctx context.Context, client api.CertificateIssuerServiceClient) error {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	_, err := client.Ping(ctx, &api.PingRequest{})
	return err
}

func watchRenewals(
	ctx context.Context,
	domains []string,
	client api.CertificateIssuerServiceClient,
	jobs chan<- certReq,
	connected prometheus.Gauge,
	log *slog.Logger,
) {
	for reconnect := false; ctx.Err() == nil; reconnect = true {
		err := receiveRenewals(ctx, domains, reconnect, client, jobs, connected, log)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, io.EOF) {
			log.WarnContext(ctx, "the renewal stream stopped with an error", "error", err)
		}
		if !waitForRetry(ctx, renewalReconnectDelay) {
			return
		}
	}
}

func receiveRenewals(
	ctx context.Context,
	domains []string,
	reconnect bool,
	client api.CertificateIssuerServiceClient,
	jobs chan<- certReq,
	connected prometheus.Gauge,
	log *slog.Logger,
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.OnCertificateRenewal(ctx, &api.OnCertificateRenewalRequest{DnsNames: domains})
	if err != nil {
		return err
	}
	// The server sends the header after it has the subscription. A renewal after the header
	// comes as an event. A renewal before it is in the reconcile of a new connection.
	if _, err = stream.Header(); err != nil {
		return err
	}
	if reconnect {
		go reconcileCertificates(ctx, domains, jobs)
	}
	log.InfoContext(ctx, "waiting for renewal events")
	connected.Set(1)
	defer connected.Set(0)
	for {
		event, recvErr := stream.Recv()
		if recvErr != nil {
			return recvErr
		}
		select {
		case jobs <- certReq{DNSName: event.GetDnsName(), Renewal: event.GetCheckId() == "", CheckID: event.GetCheckId()}:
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

// reconcileCertificates asks for each name. The server sends the certificate that it has now,
// and the storage writes it only if the serial number changed. Thus the client also gets a
// certificate that the server renewed early (ARI) or that came while the renewal stream was down.
func reconcileCertificates(ctx context.Context, domains []string, jobs chan<- certReq) {
	for _, domain := range domains {
		select {
		case jobs <- certReq{DNSName: domain}:
		case <-ctx.Done():
			return
		}
	}
}
