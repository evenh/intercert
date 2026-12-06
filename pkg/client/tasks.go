package client

import (
	"context"
	"io"
	"log/slog"
	"os"
	"slices"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func pingServer(client api.CertificateIssuerServiceClient) func() {
	return func() {
		_, err := client.Ping(context.Background(), &api.PingRequest{Msg: "ping"})

		if err != nil {
			logger.Warn("could not ping intercert host", slog.Any("error", err))
		}
	}
}

// Listen for events from the server, indicating that a certificate has been renewed with ACME
func watchForEvents(domains []string, client api.CertificateIssuerServiceClient) func() {
	return func() {
		// TODO: Automatic resubscribe when a stream dies for some reason (e.g. server goes down)
		renewalStream, err := client.OnCertificateRenewal(context.Background(), &api.OnCertificateRenewalRequest{
			DnsNames: domains,
		})

		if err != nil {
			logger.Error("could not watch for certificate renewal", slog.Any("error", err))
			os.Exit(1)
		}

		logger.Info("listening for certificate renewal events")

		go func() {
			for {
				in, err := renewalStream.Recv()

				if err == io.EOF {
					break
				}

				if err != nil {
					logger.Warn("got error while listening for renewal events", slog.Any("error", err))
					break
				}

				logger.Info("got notice from server that certificate has been renewed – queuing up a re-fetch job", slog.String("dns_name", in.DnsName))
				job := NewCertReq(in.DnsName, true)
				job.Submit()
			}
		}()

	}
}

// Check that every cert from the config is present in the file system
func ensureCertsFromConfig(storage *CertStorage, wantedDomains []string) func() {
	return func() {
		storedDomains, err := storage.LocallyStoredDomains()

		if err != nil {
			logger.Warn("could not fetch stored certs", slog.Any("error", err))
			return
		}

		// Loop over domains that shall be present
		for _, wantedDomain := range wantedDomains {

			if !slices.Contains(storedDomains, wantedDomain) {
				req := NewCertReq(wantedDomain, false)
				req.Submit()
			}
		}
	}
}
