package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// shutdownTimeout is the longest time that GracefulStop can take. Renewal streams stay open
// until the client disconnects, so GracefulStop alone does not return.
const (
	shutdownTimeout = 20 * time.Second
	// idleConnTimeout is the time after which the pool closes a connection that nobody uses.
	idleConnTimeout = 5 * time.Minute
	// minDatabaseConns is the least pool size: the notification listener holds one connection.
	minDatabaseConns = 4
)

// Run serves the issuer API until ctx is canceled. Then it stops the server gracefully.
func Run(ctx context.Context, cfg *config.ServerConfig, userAgent string, logger *slog.Logger) error {
	return run(ctx, cfg, userAgent, logger, nil)
}

// run does the work of Run. A test sets tune to change the issuer, for example to use a test CA,
// before the server starts to serve.
func run(ctx context.Context, cfg *config.ServerConfig, userAgent string, logger *slog.Logger, tune func(*IssuerService)) error {
	db, storage, err := openStorage(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	issuerService, err := NewIssuerService(cfg, db, storage, userAgent, logger)
	if err != nil {
		return err
	}
	defer issuerService.cache.Stop()
	if tune != nil {
		tune(issuerService)
	}

	ca, err := identityCA(ctx, cfg, storage)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx) // Stops the goroutines in wg when Run returns.
	defer cancel()
	// stopCtx ends ShutdownDelay after ctx. The HTTP listeners and the gRPC listener use it, so that
	// /readyz gives 503 during the delay. It ends before wg.Wait and before the database closes.
	stopCtx, stopServing := context.WithCancel(context.WithoutCancel(ctx))
	defer stopServing()
	auth := newAuthenticator(func(ctx context.Context, id, ip string) (store.Machine, error) {
		return store.SeenMachine(ctx, db, id, ip)
	}, logger.With("component", "auth"))
	// Each replica listens for the renewals and check requests of all replicas and sends them to
	// its own streams.
	wg.Go(func() { listen(ctx, db, storage, issuerService, auth, logger.With("component", "notifications")) })
	startWorkers(ctx, &wg, db, cfg, issuerService, logger)
	admin := newServerAdmin(ctx, db, issuerService, logger)
	// cancel comes first, so that the key replacements stop. The audit writes need the database.
	defer func() {
		cancel()
		admin.waitBackground()
	}()
	audit := newAuditLog(logger.With("component", "audit"))
	web, err := newWeb(ctx, cfg.OIDC, auth, admin, storage, audit, logger)
	if err != nil {
		return err
	}
	// The server does not wait for its certificate. Until the certificate is available, TLS
	// handshakes fail and /readyz gives 503.
	reg := newRegistry()
	getCertificate, hasCertificate, err := serverCertificate(ctx, &wg, reg, cfg, issuerService, logger)
	if err != nil {
		return err
	}
	health, grpcMetrics, err := startHTTP(stopCtx, &wg, reg, cfg, db, issuerService, web, hasCertificate, logger)
	if err != nil {
		return err
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(cfg.Port)))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", cfg.Port, err)
	}
	// The address of a PROXY v2 header from a trusted proxy is the address of the machine. The
	// header is optional.
	ln = proxyListener{Listener: ln, trusted: cfg.TrustedProxies}
	health.serving.Store(true)

	enrollment := NewEnrollmentService(db, ca, issuerService.policy, cfg.IdentityLifetime, logger.With("component", "enrollment"))
	enrollment.notify = issuerService.notify
	s := newGRPCServer(serverTLSConfig(getCertificate, ca), grpcMetrics, audit, auth, issuerService, enrollment, admin,
		logger.With("component", "grpc"))
	logger.InfoContext(ctx, "listening", "port", cfg.Port, "http_addr", cfg.HTTPAddr, "metrics_addr", cfg.MetricsAddr)

	// At shutdown, /readyz gives 503 at once. GracefulStop and the stop of the HTTP listeners come
	// after ShutdownDelay, so load balancers have time to stop sending new connections.
	context.AfterFunc(ctx, func() {
		health.draining.Store(true)
		time.AfterFunc(cfg.ShutdownDelay, stopServing)
	})
	return serve(stopCtx, s, ln, shutdownTimeout)
}

// newServerAdmin returns the admin service of the server. Its key replacements and forced renewals
// stop when ctx is canceled.
func newServerAdmin(ctx context.Context, db *sql.DB, issuer *IssuerService, logger *slog.Logger) *AdminService {
	admin := NewAdminService(db, issuer.storedCertificate, issuer.checks, issuer.renewCertificate, logger.With("component", "admin"))
	admin.revoke, admin.stopping = issuer.revokeCertificate, ctx.Done()
	return admin
}

// startWorkers starts the history pruning and the notifier in wg.
func startWorkers(ctx context.Context, wg *sync.WaitGroup, db *sql.DB, cfg *config.ServerConfig, issuer *IssuerService, logger *slog.Logger) {
	wg.Go(func() { pruneHistory(ctx, db, cfg.HistoryRetention, logger.With("component", "retention")) })
	wg.Go(func() { issuer.notify.run(ctx) })
	wg.Go(func() { issuer.notify.watchExpiry(ctx, issuer.storedCertificate) })
}

// openStorage opens the database and the encrypted CertMagic storage in it. The caller closes
// the database.
func openStorage(ctx context.Context, cfg *config.ServerConfig, logger *slog.Logger) (*sql.DB, *store.PostgresStorage, error) {
	encryptionKey, previousKeys, err := ReadEncryptionKeys(cfg)
	if err != nil {
		return nil, nil, err
	}
	// In a service mesh, the mesh can encrypt the connection, so this is not an error.
	if sslmode, unverified := store.UnverifiedTLS(cfg.DatabaseURL); unverified {
		logger.WarnContext(ctx, "the connection to Postgres is not authenticated with TLS. Set sslmode=verify-full in the database URL",
			"sslmode", sslmode)
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}
	// A cap makes a burst of requests wait for a connection. Without it, many replicas can use
	// all the connections of Postgres. No code holds a connection while it waits for another.
	configurePool(db, cfg.DatabaseMaxConns)
	storage, err := store.NewPostgresStorage(db, encryptionKey, logger.With("component", "store"), previousKeys...)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return db, storage, nil
}

// ReadEncryptionKeys reads the current encryption key and, if it is configured, the previous key.
func ReadEncryptionKeys(cfg *config.ServerConfig) ([]byte, [][]byte, error) {
	current, err := store.ReadEncryptionKey(cfg.EncryptionKeyFile)
	if err != nil {
		return nil, nil, err
	}
	if cfg.PreviousEncryptionKeyFile == "" {
		return current, nil, nil
	}
	previous, err := store.ReadEncryptionKey(cfg.PreviousEncryptionKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read the previous encryption key: %w", err)
	}
	return current, [][]byte{previous}, nil
}

// listen runs store.Listen until ctx is canceled. It gives the unlock messages to the storage, the
// machine messages to the authenticator and the streams, and the other messages to the streams of
// the issuer.
func listen(ctx context.Context, db *sql.DB, storage *store.PostgresStorage, issuer *IssuerService, auth *authenticator, logger *slog.Logger) {
	store.Listen(ctx, db, logger, func(channel, payload string) {
		switch channel {
		case store.ChannelUnlock:
			storage.Unlocked(payload)
		case store.ChannelMachine:
			auth.forget(payload)
			issuer.renewals.end(payload)
		default:
			issuer.checks.handle(channel, payload)
		}
	}, func(context.Context) error {
		auth.forget("") // A lost notification can be a revoke.
		// A lost notification can also be a renewal or a reconcile request. The streams ask for all
		// names again after the spread delay, and the server sends all certificates that it has.
		issuer.renewals.deliverReconcile("")
		return nil
	})
}

// startHTTP starts the HTTP listener and the metrics listener in wg. They stop when ctx is
// canceled. It returns the readiness
// for /readyz and the metrics of the gRPC listener. hasCertificate tells if the server
// certificate is available. If MetricsAddr is empty, the metrics listener is off.
func startHTTP(
	ctx context.Context,
	wg *sync.WaitGroup,
	reg *prometheus.Registry,
	cfg *config.ServerConfig,
	db *sql.DB,
	issuer *IssuerService,
	web *ui,
	hasCertificate func() bool,
	logger *slog.Logger,
) (*readiness, *grpcMetrics, error) {
	reg.MustRegister(issuer.collectors()...)
	reg.MustRegister(newDBCollector(db, issuer.storedCertificate, logger.With("component", "metrics")))
	health := &readiness{db: db, hasCertificate: hasCertificate}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.HTTPAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen on %s: %w", cfg.HTTPAddr, err)
	}
	var metricsLn net.Listener
	if cfg.MetricsAddr != "" {
		if metricsLn, err = lc.Listen(ctx, "tcp", cfg.MetricsAddr); err != nil {
			_ = ln.Close()
			return nil, nil, fmt.Errorf("listen on %s: %w", cfg.MetricsAddr, err)
		}
	}
	mux := newHTTPHandler(health)
	if web != nil {
		web.register(mux)
	}
	wg.Go(func() { serveHTTP(ctx, ln, mux, logger.With("component", "http")) })
	if metricsLn != nil {
		wg.Go(func() { serveHTTP(ctx, metricsLn, newMetricsHandler(reg), logger.With("component", "metrics")) })
	}
	return health, newGRPCMetrics(reg), nil
}

// newWeb sets the token verifier of auth if OIDC is configured. Then it returns the web UI, or
// nil if the UI has no public URL.
func newWeb(
	ctx context.Context,
	c config.OIDC,
	auth *authenticator,
	admin *AdminService,
	storage certmagic.Storage,
	audit *auditLog,
	logger *slog.Logger,
) (*ui, error) {
	if c.Issuer == "" {
		return nil, nil //nolint:nilnil // A nil UI means that the UI is off.
	}
	auth.tokens = newTokenVerifier(ctx, c, logger.With("component", "oidc"))
	if c.PublicURL == "" {
		return nil, nil //nolint:nilnil // A nil UI means that the UI is off.
	}
	return newUI(ctx, c, auth.tokens, admin, storage, audit, logger.With("component", "ui"))
}

// identityCA returns the identity CA from files, or from storage if no files are configured.
func identityCA(ctx context.Context, cfg *config.ServerConfig, storage certmagic.Storage) (*identity.CA, error) {
	if cfg.IdentityCACertFile != "" {
		return identity.LoadCA(cfg.IdentityCACertFile, cfg.IdentityCAKeyFile)
	}
	return identity.LoadOrCreateCA(ctx, storage)
}

// serverCertificate returns the tls.Config.GetCertificate function for the server certificate,
// and a function that tells if the certificate is available. If TLSCertFile is set, the
// certificate comes from files that a goroutine in wg reads again at an interval. If not,
// CertMagic gets and renews a certificate for config.Hostname in the background.
func serverCertificate(
	ctx context.Context,
	wg *sync.WaitGroup,
	reg prometheus.Registerer,
	cfg *config.ServerConfig,
	issuer *IssuerService,
	logger *slog.Logger,
) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), func() bool, error) {
	if cfg.TLSCertFile != "" {
		f, err := newFileCertificate(cfg.TLSCertFile, cfg.TLSKeyFile, logger.With("component", "tls"))
		if err != nil {
			return nil, nil, err
		}
		reg.MustRegister(f.collector())
		wg.Go(func() { f.run(ctx, certFileReloadInterval) })
		return f.getCertificate, func() bool { return certificateValidAt(f.current(), time.Now()) }, nil
	}
	if err := issuer.policy.allowlist.isDNSNameAllowed(cfg.Hostname); err != nil {
		return nil, nil, fmt.Errorf("the server hostname %s is not in the domain allowlist: %w", cfg.Hostname, err)
	}
	// A client that connects with an IP address sends no server name.
	issuer.magic.DefaultServerName = cfg.Hostname
	logger.InfoContext(ctx, "getting the server certificate", "dns_name", cfg.Hostname)
	// If the ACME CA or the DNS provider fails, CertMagic tries again with a backoff. The
	// server continues to run.
	if err := issuer.magic.ManageAsync(ctx, []string{cfg.Hostname}); err != nil {
		return nil, nil, fmt.Errorf("manage the server certificate for %s: %w", cfg.Hostname, err)
	}
	name := strings.ToLower(cfg.Hostname)
	hasCertificate := func() bool { return hasValidCertificate(issuer.cache, name, time.Now()) }
	// A failed first order pauses the name, and CertMagic then stops its tries. CertMagic renews
	// only the certificates that it has in the cache, so this goroutine orders again.
	wg.Go(func() {
		paused := func(ctx context.Context) *store.ACMEPause {
			pause, err := store.ACMEPauseOf(ctx, issuer.db, name)
			if err != nil {
				return nil
			}
			return pause
		}
		obtainUntilReady(ctx, func() bool {
			return len(issuer.cache.AllMatchingCertificates(name)) > 0
		}, func(ctx context.Context) time.Duration {
			if pause := paused(ctx); pause != nil {
				return time.Until(pause.Until)
			}
			return store.PauseBase
		}, func(ctx context.Context) error {
			if paused(ctx) != nil {
				return nil // An administrator or a later failure made a new pause. Wait again.
			}
			return issuer.magic.ManageSync(ctx, []string{cfg.Hostname})
		}, logger.With("component", "tls"))
	})
	return issuer.magic.GetCertificate, hasCertificate, nil
}

// minObtainWait is the shortest wait between two orders of the server certificate.
const minObtainWait = time.Minute

// obtainUntilReady calls obtain until hasCertificate is true or ctx is done. Before each try, it
// waits for the time that wait returns, but not less than minObtainWait and not more than
// store.PauseBase. The short limit makes sure that the function sees a pause that an administrator
// removed. The pause of a failed order is also in pauseBeforeOrder, so the pause still applies.
func obtainUntilReady(
	ctx context.Context,
	hasCertificate func() bool,
	wait func(context.Context) time.Duration,
	obtain func(context.Context) error,
	logger *slog.Logger,
) {
	for !hasCertificate() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(max(wait(ctx), minObtainWait), store.PauseBase)):
		}
		if hasCertificate() {
			return
		}
		if err := obtain(ctx); err != nil && ctx.Err() == nil {
			logger.WarnContext(ctx, "cannot get the server certificate, and the server will try again", "error", err)
		}
	}
}

// serverTLSConfig returns the TLS configuration of the gRPC listener. A client certificate is
// optional in the handshake, so public methods work without one. The authenticator requires it
// for all other methods.
func serverTLSConfig(getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), ca *identity.CA) *tls.Config {
	c := identity.TLSConfig()
	c.GetCertificate = getCertificate
	c.ClientAuth = tls.VerifyClientCertIfGiven
	c.ClientCAs = ca.Pool()
	return c
}

// minClientPing is the shortest interval of client pings that the server accepts. The client
// pings at identity.KeepaliveInterval. A client that pings more often gets GOAWAY.
const minClientPing = identity.KeepaliveInterval / 2

const (
	// maxRecvMsgSize is the largest request. The largest valid request is a status report with
	// 100 statuses, which needs much less.
	maxRecvMsgSize = 256 << 10
	// maxConcurrentStreams is the largest number of open calls on one connection. A client
	// needs one renewal stream and a few unary calls.
	maxConcurrentStreams = 32
)

// newGRPCServer returns a gRPC server with TLS, an audit log, authentication, the issuer and
// enrollment APIs and the health service. Reflection stays off.
func newGRPCServer(
	tlsConfig *tls.Config,
	metrics *grpcMetrics,
	audit *auditLog,
	auth *authenticator,
	issuer api.CertificateIssuerServiceServer,
	enrollment api.EnrollmentServiceServer,
	admin api.AdminServiceServer,
	logger *slog.Logger,
) *grpc.Server {
	rec := recovery{logger: logger}
	s := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		grpc.MaxRecvMsgSize(maxRecvMsgSize),
		grpc.MaxConcurrentStreams(maxConcurrentStreams),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    identity.KeepaliveInterval,
			Timeout: identity.KeepaliveTimeout,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             minClientPing,
			PermitWithoutStream: true,
		}),
		// The audit log comes first, so it also records the calls that the authenticator refuses.
		// The recovery comes after the audit log, so the metrics and the audit see the error.
		grpc.ChainUnaryInterceptor(metrics.unary, audit.unary, rec.unary, auth.unary),
		grpc.ChainStreamInterceptor(metrics.stream, audit.stream, rec.stream, auth.stream),
	)
	api.RegisterCertificateIssuerServiceServer(s, issuer)
	api.RegisterEnrollmentServiceServer(s, enrollment)
	api.RegisterAdminServiceServer(s, admin)
	healthpb.RegisterHealthServer(s, health.NewServer())
	return s
}

// recovery turns a panic in a handler into an Internal error, so that one bad call cannot stop the
// replica with all of its renewal streams.
type recovery struct{ logger *slog.Logger }

//nolint:nonamedreturns // The deferred recover sets the result.
func (r recovery) unary(
	ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
) (res any, err error) {
	defer r.recover(ctx, info.FullMethod, &err)
	return handler(ctx, req)
}

//nolint:nonamedreturns // The deferred recover sets the result.
func (r recovery) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	defer r.recover(ss.Context(), info.FullMethod, &err)
	return handler(srv, ss)
}

func (r recovery) recover(ctx context.Context, method string, err *error) {
	if p := recover(); p != nil {
		r.logger.ErrorContext(ctx, "a handler panicked", "method", method, "panic", p, "stack", string(debug.Stack()))
		*err = status.Error(codes.Internal, "the server had an internal error")
	}
}

// serve runs s on ln until ctx is canceled or Serve returns an error. At shutdown, the calls
// in progress have timeout to complete. Then serve closes the remaining connections.
func serve(ctx context.Context, s *grpc.Server, ln net.Listener, timeout time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		force := time.AfterFunc(timeout, s.Stop)
		defer force.Stop()
		s.GracefulStop()
	}()

	err := s.Serve(ln)
	cancel()
	<-stopped
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

// configurePool sets the size of the connection pool. maxConns is the most connections.
func configurePool(db *sql.DB, maxConns int) {
	maxConns = max(maxConns, minDatabaseConns)
	db.SetMaxOpenConns(maxConns)
	// database/sql keeps only 2 idle connections by default. A burst would then open and close
	// connections, and each new connection costs a TLS and a login round trip.
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxIdleTime(idleConnTimeout)
}
