package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
)

const (
	pingInterval = 10 * time.Minute
	pingTimeout  = 10 * time.Second
	// defaultReconcileInterval is the time between two reconciles until the server tells another
	// time. The server has the setting. The limits are the same as in the server.
	defaultReconcileInterval = time.Hour
	minReconcileInterval     = 5 * time.Minute
	maxReconcileInterval     = 24 * time.Hour
	certificateQueueSize     = 10
	// certificateWorkers is the number of certificate requests at the same time. A request waits
	// for the server and not for the CPU, and a DNS-01 order can need minutes, so the number does
	// not depend on the CPU count.
	certificateWorkers = 4
)

// Run connects to the server and keeps the certificates of config up to date until ctx is canceled.
func Run(ctx context.Context, cfg *config.ClientConfig, userAgent string, logger *slog.Logger) error {
	if err := validateConfig(cfg); err != nil {
		return fmt.Errorf("invalid client configuration: %w", err)
	}
	reg := prometheus.NewRegistry()
	d, err := newDelivery(cfg, newMetrics(reg), logger.With("subsystem", "delivery"))
	if err != nil {
		return fmt.Errorf("invalid client configuration: %w", err)
	}
	if err = makeStorage(cfg.Storage); err != nil {
		return err
	}
	id, err := loadIdentity(cfg.IdentityDir())
	if err != nil {
		return err
	}
	reg.MustRegister(identityGauges(id)...)
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx) // Stops the metrics listener if Run returns early.
	defer cancel()
	if cfg.MetricsAddr != "" {
		var lc net.ListenConfig
		ln, listenErr := lc.Listen(ctx, "tcp", cfg.MetricsAddr)
		if listenErr != nil {
			return fmt.Errorf("listen on %s: %w", cfg.MetricsAddr, listenErr)
		}
		wg.Go(func() { serveMetrics(ctx, ln, reg, logger.With("subsystem", "metrics")) })
	}
	// The process catches SIGHUP before the first slow step. Without it, a SIGHUP during the
	// enrollment stops the process.
	reload, stopReload := notifyReload()
	defer stopReload()
	schedule := newReconcileSchedule()
	wg.Go(func() { reloadOnSignal(ctx, reload, schedule, logger) })
	if err = ensureIdentity(ctx, cfg, d.names(), id, userAgent, logger); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	addr := cfg.Server
	logger.InfoContext(ctx, "connecting to the server", "address", addr, "machine_id", id.id)
	conn, err := dial(cfg, id, userAgent, logger)
	if err != nil {
		return err
	}
	defer conn.Close()

	client := api.NewCertificateIssuerServiceClient(conn)
	if err = pingUntilUp(ctx, client, id, schedule, logger); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	logger.InfoContext(ctx, "the client is running", "address", addr)
	if len(cfg.Certificates) == 0 {
		logger.InfoContext(ctx, "the configuration has no certificates to deliver")
	}
	identityErr := make(chan error, 1)
	wg.Go(func() {
		if renewErr := renewIdentity(ctx, api.NewEnrollmentServiceClient(conn), id, logger.With("subsystem", "identity")); renewErr != nil {
			identityErr <- renewErr
			cancel() // The client cannot work without an identity. The service manager starts it again.
		}
	})
	runClient(ctx, client, d, schedule, cfg.RetryPeriod, logger)
	select {
	case err = <-identityErr:
		return err
	default:
		return nil
	}
}

// dial returns a connection to the server with mTLS and the identity of the machine. The client
// trusts the CA certificates in ServerCAFile, or the system roots if ServerCAFile is empty. Each
// TLS handshake logs the certificate of the server, so the log shows who controls the server.
func dial(cfg *config.ClientConfig, id *machineIdentity, userAgent string, logger *slog.Logger) (*grpc.ClientConn, error) {
	tlsConfig := identity.TLSConfig()
	tlsConfig.GetClientCertificate = id.clientCertificate
	tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf := cs.PeerCertificates[0]
		fingerprint := sha256.Sum256(leaf.Raw)
		logger.Info("connected to the server", "server_name", cs.ServerName,
			"subject", leaf.Subject.String(), "issuer", leaf.Issuer.String(),
			"sha256", hex.EncodeToString(fingerprint[:]), "not_after", leaf.NotAfter)
		return nil
	}
	if cfg.ServerCAFile != "" {
		var err error
		if tlsConfig.RootCAs, err = identity.LoadRoots(cfg.ServerCAFile); err != nil {
			return nil, err
		}
	}
	addr := cfg.Server
	conn, err := grpc.NewClient(cfg.DialTarget(),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.DefaultConfig}),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:    identity.KeepaliveInterval,
			Timeout: identity.KeepaliveTimeout,
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithUserAgent(userAgent+";"),
	)
	if err != nil {
		return nil, fmt.Errorf("configure connection to %s: %w", addr, err)
	}
	return conn, nil
}

func validateConfig(c *config.ClientConfig) error {
	if err := c.ValidateServer(); err != nil {
		return err
	}
	if c.RetryPeriod <= 0 {
		return errors.New("the retry period must be positive")
	}
	return nil
}

func runClient(ctx context.Context, client api.CertificateIssuerServiceClient, d *delivery, schedule *reconcileSchedule, retryPeriod time.Duration, logger *slog.Logger) {
	domains := d.names()
	jobs := make(chan certReq, certificateQueueSize)
	checks := make(chan certReq, certificateQueueSize) // Check requests do not wait for a certificate request.
	r := newRetries(retryPeriod, jobs)
	var workers sync.WaitGroup
	for id := range certificateWorkers {
		workers.Go(func() {
			runCertWorker(ctx, jobs, client, d, r, logger.With("subsystem", "queue.worker", "worker_id", id+1))
		})
	}
	workers.Go(func() {
		runCertWorker(ctx, checks, client, d, r, logger.With("subsystem", "queue.check"))
	})
	workers.Go(func() {
		watchRenewals(ctx, domains, client, jobs, checks, schedule.sync, d.metrics.stream, logger.With("subsystem", "tasks.renewal"))
	})
	// The first reconcile starts at once, so that a slow stream does not delay it. The stream
	// also reconciles after the server has the subscription, so that no renewal falls between.
	workers.Go(func() {
		reconcile := func() { reconcileCertificates(ctx, domains, jobs) }
		reconcile()
		schedule.run(ctx, reconcile, func() {
			logger.InfoContext(ctx, "reconcile now")
			r.resetAll()
			reconcile()
		})
	})
	// The reconcile after a new renewal stream waits a random time, so that the machines of a
	// replica that restarted do not all ask at the same time.
	workers.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-schedule.syncs:
				if !waitForRetry(ctx, rand.N(syncSpread)) { //nolint:gosec // The spread needs no crypto random.
					return
				}
				reconcileCertificates(ctx, domains, jobs)
			}
		}
	})
	workers.Go(func() {
		runPeriodically(ctx, pingInterval, func() {
			if err := pingServer(ctx, client, schedule); err != nil && ctx.Err() == nil {
				logger.WarnContext(ctx, "cannot ping the server", "error", err)
			}
		})
	})
	workers.Wait()
}

func runPeriodically(ctx context.Context, interval time.Duration, run func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
