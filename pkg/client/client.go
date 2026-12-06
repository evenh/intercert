package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
)

const (
	pingInterval         = 10 * time.Minute
	pingTimeout          = 10 * time.Second
	reconcileInterval    = time.Hour
	certificateQueueSize = 10
)

// Run connects to the server and keeps the certificates of config up to date until ctx is canceled.
func Run(ctx context.Context, config *config.ClientConfig, userAgent string, logger *slog.Logger) error {
	if err := validateConfig(config); err != nil {
		return fmt.Errorf("invalid client configuration: %w", err)
	}
	creds, err := transportCredentials(config)
	if err != nil {
		return err
	}
	addr := config.DialAddr()
	logger.InfoContext(ctx, "connecting to the server", "address", addr)
	conn, err := grpc.NewClient(addr,
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.DefaultConfig}),
		grpc.WithTransportCredentials(creds),
		grpc.WithUserAgent(userAgent+";"),
	)
	if err != nil {
		return fmt.Errorf("configure connection to %s: %w", addr, err)
	}
	defer conn.Close()

	client := api.NewCertificateIssuerServiceClient(conn)
	if err = pingServer(ctx, client); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("ping intercert at %s: %w", addr, err)
	}
	storage, err := NewCertStorage(config.CertDir(), logger.With("subsystem", "storage"))
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "the client is running", "address", addr)
	runClient(ctx, client, storage, config.Domains, logger)
	return nil
}

// transportCredentials returns mTLS credentials with the identity of the machine. The client
// trusts the CA certificates in ServerCAFile, or the system roots if ServerCAFile is empty.
func transportCredentials(config *config.ClientConfig) (credentials.TransportCredentials, error) {
	dir := config.IdentityDir()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, fmt.Errorf("load the machine identity from %s (the machine must be enrolled): %w", dir, err)
	}
	tlsConfig := identity.TLSConfig()
	tlsConfig.Certificates = []tls.Certificate{cert}
	if config.ServerCAFile != "" {
		caPEM, readErr := os.ReadFile(config.ServerCAFile)
		if readErr != nil {
			return nil, fmt.Errorf("read the server CA file: %w", readErr)
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("the server CA file %s has no PEM certificates", config.ServerCAFile)
		}
	}
	return credentials.NewTLS(tlsConfig), nil
}

func validateConfig(c *config.ClientConfig) error {
	if len(c.Domains) == 0 {
		return errors.New("no domains specified")
	}
	if c.Hostname == "" {
		return errors.New("hostname was empty")
	}
	return nil
}

func runClient(
	ctx context.Context,
	client api.CertificateIssuerServiceClient,
	storage *CertStorage,
	domains []string,
	logger *slog.Logger,
) {
	jobs := make(chan certReq, certificateQueueSize)
	var workers sync.WaitGroup
	for id := range runtime.NumCPU() {
		workers.Go(func() {
			runCertWorker(ctx, jobs, client, storage, logger.With("subsystem", "queue.worker", "worker_id", id+1))
		})
	}
	workers.Go(func() {
		watchRenewals(ctx, domains, client, jobs, logger.With("subsystem", "tasks.renewal"))
	})
	workers.Go(func() {
		reconcile := func() { reconcileCertificates(ctx, storage, domains, jobs) }
		reconcile()
		runPeriodically(ctx, reconcileInterval, reconcile)
	})
	workers.Go(func() {
		runPeriodically(ctx, pingInterval, func() {
			if err := pingServer(ctx, client); err != nil && ctx.Err() == nil {
				logger.WarnContext(ctx, "cannot ping the server", "error", err)
			}
		})
	})
	workers.Wait()
}

func runPeriodically(ctx context.Context, interval time.Duration, run func()) {
	ticks := time.Tick(interval)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			run()
		}
	}
}
