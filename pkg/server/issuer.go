package server

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/dnsprovider"
	"github.com/evenh/intercert/pkg/logging"
	"github.com/evenh/intercert/pkg/store"

	"github.com/caddyserver/certmagic"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// IssuerService is the gRPC service that gets certificates for clients.
type IssuerService struct {
	api.UnimplementedCertificateIssuerServiceServer

	magic    *certmagic.Config
	cache    *certmagic.Cache
	renewals *renewalSubscriptions
	checks   *machineChecks
	policy   *policy
	db       *sql.DB // Nil in tests that make an IssuerService directly.
	logger   *slog.Logger

	acmeEvents *prometheus.CounterVec // Nil in tests that make an IssuerService directly.
	expiry     *prometheus.GaugeVec

	orders  newOrders          // Limits the new ACME orders of each machine.
	obtains singleflight.Group // Concurrent requests for one name share one ManageSync.
}

// presenceInterval is the time between two records of a connected machine. It is less than the
// online window of the admin API, so a connected machine is always online.
const presenceInterval = 20 * time.Second

const (
	// newOrdersPerHour and newOrdersBurst limit the new ACME orders of one machine on one
	// replica. A new order is a name without a certificate in storage. The ACME CA limits new
	// certificates for each registered domain, and all machines share that limit.
	newOrdersPerHour = 10
	newOrdersBurst   = 10
)

// newOrders limits the new ACME orders of each machine.
// ponytail: the limit applies on each replica, and the map grows with the number of machines.
// The count of ACME orders in the database limits all replicas together (acmeBlocked).
type newOrders struct {
	mu       sync.Mutex
	machines map[string]*rate.Limiter
}

// allow reports whether the machine with the ID id can start a new ACME order now.
func (o *newOrders) allow(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.machines == nil {
		o.machines = make(map[string]*rate.Limiter)
	}
	l, ok := o.machines[id]
	if !ok {
		l = rate.NewLimiter(rate.Every(time.Hour/newOrdersPerHour), newOrdersBurst)
		o.machines[id] = l
	}
	return l.Allow()
}

// keyType is the type of the private keys of new certificates. ECDSA P-384 follows CNSA 1.0
// and the recommendation of Let's Encrypt (https://letsencrypt.org/2026/12/03/crypto-algorithms).
// A renewal makes a new key, so existing certificates change to this type at their next renewal.
// CertMagic after v0.25.6 also uses P-384 by default (commit a40b9df). The explicit value keeps
// the key type the same if the default changes again.
const keyType = certmagic.P384

// NewIssuerService returns an IssuerService for config. All replicas must use the same storage
// and database. The policy keeps its decisions in db.
func NewIssuerService(
	config *config.ServerConfig,
	db *sql.DB,
	storage certmagic.Storage,
	userAgent string,
	logger *slog.Logger,
) (*IssuerService, error) {
	dnsProvider, err := dnsprovider.New(config.DNSProvider)
	if err != nil {
		return nil, fmt.Errorf("configure DNS provider: %w", err)
	}

	certmagic.UserAgent = userAgent
	issuerLogger := logger.With("component", "issuer")
	cmLogger := logging.CertMagicLogger(issuerLogger).Named("certmagic")

	renewals := &renewalSubscriptions{}
	checks := &machineChecks{streams: renewals}
	if db != nil {
		checks.notify = func(ctx context.Context, channel, payload string) error {
			return store.Notify(ctx, db, channel, payload)
		}
		renewals.notify = func(ctx context.Context, dnsName string) error {
			notifyErr := store.Notify(ctx, db, store.ChannelRenewed, dnsName)
			if notifyErr != nil {
				issuerLogger.WarnContext(ctx, "cannot notify the other replicas about a renewal", "dns_name", dnsName, "error", notifyErr)
			}
			return notifyErr
		}
	}
	acmeEvents := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "intercert_acme_events_total",
		Help: "CertMagic events on this replica, for example cert_obtained and cert_failed.",
	}, []string{logEvent})
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		RenewCheckInterval: config.ExpiryCheckAt,
		Logger:             cmLogger,
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})
	magic = certmagic.New(cache, certmagic.Config{
		Logger:     cmLogger,
		MustStaple: false,
		KeySource:  certmagic.StandardKeyGenerator{KeyType: keyType},
		Storage:    storage,
		OnEvent: func(ctx context.Context, event string, data map[string]any) error {
			acmeEvents.WithLabelValues(event).Inc()
			recordACMEEvent(ctx, db, issuerLogger, event, data)
			return renewals.publish(ctx, event, data)
		},
	})

	acmeIssuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA:                      config.Directory,
		Email:                   config.Email,
		Agreed:                  config.Agree,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		Logger:                  cmLogger.Named("acme"),
		DNS01Solver:             newDNSSolver(config, dnsProvider, cmLogger.Named("dnsprovider")),
		// The ACME client finds the address of the CA with this DNS server. Empty means the
		// system resolver.
		Resolver: config.DNSResolver,
		// The smallest chain has the leaf and the intermediate only, without cross-signed
		// roots. The clients of the machines must trust the root of the intermediate.
		PreferredChains: certmagic.ChainPreference{Smallest: new(true)},
	})
	magic.Issuers = []certmagic.Issuer{acmeIssuer}

	issuer := &IssuerService{
		acmeEvents: acmeEvents,
		expiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "intercert_certificate_expiry_timestamp_seconds",
			Help: "End of validity of each certificate that this replica sent to a machine.",
		}, []string{"name"}),
		renewals: renewals,
		checks:   checks,
		db:       db,
		magic:    magic,
		cache:    cache,
		logger:   issuerLogger,
		policy: &policy{
			load:      policyLoader(db),
			allowlist: newAllowlist(config.Domains, logger.With("component", "allowlist")),
			db:        db,
		},
	}

	if config.TLSCertFile == "" {
		issuer.policy.serverName = strings.ToLower(config.Hostname)
	}
	issuerLogger.Info("configured the certificate issuer service",
		slog.String("acme_directory", config.Directory),
		slog.String("key_type", string(keyType)),
	)

	return issuer, nil
}

// policyLoader returns the function of policy.load that reads the policy from db.
func policyLoader(db *sql.DB) func(context.Context) (config.Policy, error) {
	return func(ctx context.Context) (config.Policy, error) { return store.LoadPolicy(ctx, db) }
}

// dnsResolverTimeout is the propagation timeout with a DNS resolver. A resolver can cache a
// negative answer for the SOA minimum TTL of the zone, so the timeout is longer than the
// CertMagic default.
const dnsResolverTimeout = 10 * time.Minute

// newDNSSolver returns the DNS-01 solver. If DNSResolver is set, all DNS queries of CertMagic go
// to that resolver.
func newDNSSolver(config *config.ServerConfig, provider certmagic.DNSProvider, logger *zap.Logger) *certmagic.DNS01Solver {
	s := &certmagic.DNS01Solver{
		DNSProvider: provider,
		Logger:      logger,
		TTL:         time.Minute,
		// CertMagic #427: the propagation check can pass when only one authoritative
		// nameserver has the record. A delay gives the other nameservers time.
		PropagationDelay: config.DNSPropagationDelay,
	}
	if config.DNSResolver != "" {
		s.Resolvers = []string{config.DNSResolver}
		s.PropagationTimeout = dnsResolverTimeout
	}
	return s
}

// IssueCert gets a certificate for a DNS name that the policy allows for the machine, and returns
// it with its private key.
func (s *IssuerService) IssueCert(ctx context.Context, req *api.IssueCertRequest) (*api.IssueCertResponse, error) {
	dnsName := req.GetDnsName()
	if !validDNSName(dnsName) {
		return nil, status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name. Only the first label can be \"*\"", dnsName)
	}
	reqLog := s.logger.With(slog.String("dns_name", dnsName))
	m, ok := machineFrom(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "the call has no machine")
	}
	reqLog = reqLog.With(slog.String("machine_id", m.ID))
	reqLog.InfoContext(ctx, "received a certificate request")

	state, err := s.policy.authorize(ctx, m, dnsName, peerIP(ctx))
	switch {
	case errors.Is(err, store.ErrTooManyPending):
		reqLog.WarnContext(ctx, "the machine has too many pending names")
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	case err != nil:
		reqLog.ErrorContext(ctx, "cannot authorize the DNS name", slog.Any("error", err))
		return nil, status.Error(codes.Unavailable, "cannot authorize the DNS name")
	case state == store.NamePending:
		reqLog.InfoContext(ctx, "the DNS name waits for an administrator")
		return nil, status.Errorf(codes.FailedPrecondition, "%s waits for approval by an administrator", dnsName)
	case state != store.NameAllowed:
		reqLog.WarnContext(ctx, "the policy denies the DNS name")
		return nil, status.Errorf(codes.PermissionDenied, "the policy denies %s for this machine", dnsName)
	}

	// A name without a certificate in storage needs a new ACME order.
	if _, cacheErr := s.magic.CacheManagedCertificate(ctx, dnsName); cacheErr != nil {
		if !s.orders.allow(m.ID) {
			reqLog.WarnContext(ctx, "the machine started too many new ACME orders")
			return nil, status.Errorf(codes.ResourceExhausted, "a machine can get at most %d new certificates in one hour", newOrdersPerHour)
		}
		// The count of all replicas is in the database, so the server does not use up a limit of the CA.
		why, blockErr := acmeBlocked(ctx, s.db, dnsName)
		if blockErr != nil {
			reqLog.WarnContext(ctx, "cannot count the ACME orders", slog.Any("error", blockErr))
		} else if why != "" {
			reqLog.WarnContext(ctx, "a new ACME order would break a rate limit", slog.String("reason", why))
			return nil, status.Errorf(codes.ResourceExhausted, "the server cannot order a certificate for %s now: %s", dnsName, why)
		}
	}
	// ManageSync gets the certificate from the CA, or from storage when it is already there.
	// Concurrent requests for one name share one call, so that each waits for one storage lock.
	_, err, _ = s.obtains.Do(strings.ToLower(dnsName), func() (any, error) {
		return nil, s.magic.ManageSync(ctx, []string{dnsName})
	})
	if err != nil {
		reqLog.WarnContext(ctx, "cannot get the certificate", slog.Any("error", err))
		return nil, status.Error(codes.Unavailable, "cannot get the certificate")
	}

	cert, err := s.magic.CacheManagedCertificate(ctx, dnsName)
	if err != nil {
		reqLog.WarnContext(ctx, "cannot load the managed certificate", slog.Any("error", err))
		return nil, status.Error(codes.Unavailable, "cannot load the certificate")
	}

	privateKey, err := pemEncodeKey(cert.PrivateKey)
	if err != nil {
		reqLog.ErrorContext(ctx, "cannot encode the private key", slog.Any("error", err))
		return nil, status.Error(codes.Internal, "cannot encode the private key")
	}

	if s.expiry != nil && cert.Leaf != nil {
		s.expiry.WithLabelValues(dnsName).Set(float64(cert.Leaf.NotAfter.Unix()))
	}
	reqLog.InfoContext(ctx, "sent the certificate and private key to the client")
	return &api.IssueCertResponse{
		Certificate: pemEncodeCerts(cert.Certificate),
		PrivateKey:  string(privateKey),
		Names:       cert.Names,
	}, nil
}

// Ping returns "pong". Clients use it to make sure that the server is available.
func (s *IssuerService) Ping(_ context.Context, _ *api.PingRequest) (*api.PingResponse, error) {
	return &api.PingResponse{}, nil
}

// renewCertificate renews the certificate of dnsName now. If the renewal works, CertMagic emits
// the renewal event, and publish sends it to all replicas.
func (s *IssuerService) renewCertificate(ctx context.Context, dnsName string) error {
	return s.magic.RenewCertSync(ctx, dnsName, true)
}

// OnCertificateRenewal sends an event to the client each time the server renews one of the
// requested certificates. The stream stays open until the client closes it.
func (s *IssuerService) OnCertificateRenewal(
	req *api.OnCertificateRenewalRequest,
	res api.CertificateIssuerService_OnCertificateRenewalServer,
) error {
	ctx := res.Context()
	m, ok := machineFrom(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "the call has no machine")
	}
	if len(req.GetDnsNames()) > maxEnrollNames {
		return status.Errorf(codes.InvalidArgument, "a renewal stream can have at most %d DNS names", maxEnrollNames)
	}
	for _, name := range req.GetDnsNames() {
		if !validDNSName(renewalName(name)) {
			return status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name", name)
		}
	}
	// ponytail: two streams that start at the same time can both pass the check.
	if s.renewals.streams(m.ID) >= maxRenewalStreams {
		return status.Errorf(codes.ResourceExhausted, "a machine can have at most %d renewal streams", maxRenewalStreams)
	}
	events, unsubscribe := s.renewals.subscribe(m.ID, req.GetDnsNames())
	defer unsubscribe()
	// The header tells the client that the subscription is live before the first event.
	if err := res.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	presence := time.NewTicker(presenceInterval)
	defer presence.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-presence.C:
			s.markSeen(ctx, m.ID)
		case event := <-events:
			if err := s.sendEvent(ctx, res, m, event); err != nil {
				return err
			}
		}
	}
}

// markSeen records that the machine is connected. An open stream has no other call, so the
// administrator would see the machine as offline. A failure only logs, and the next tick tries
// again.
func (s *IssuerService) markSeen(ctx context.Context, machineID string) {
	if s.db == nil {
		return
	}
	if _, err := store.SeenMachine(ctx, s.db, machineID, ""); err != nil {
		s.logger.WarnContext(ctx, "cannot record that the machine is connected", "machine_id", machineID, "error", err)
	}
}

// sendEvent sends event to the machine m if the machine is still approved and the policy
// allows the name of a renewal event.
func (s *IssuerService) sendEvent(
	ctx context.Context,
	res api.CertificateIssuerService_OnCertificateRenewalServer,
	m store.Machine,
	event *api.OnCertificateRenewalResponse,
) error {
	// A revoke does not close the stream, so each event reads the state again.
	if err := s.approved(ctx, m.ID); err != nil {
		s.logger.WarnContext(ctx, "closed the renewal stream of a machine that is not approved", "machine_id", m.ID, "error", err)
		return err
	}
	if event.GetCheckId() != "" {
		if err := res.Send(event); err != nil {
			return err
		}
		s.logger.InfoContext(ctx, "sent a check request to the client", "dns_name", event.GetDnsName(), "machine_id", m.ID)
		return nil
	}
	name := event.GetDnsName()
	// The policy applies at each event, so a change of the policy applies at once.
	if state, err := s.policy.authorize(ctx, m, name, peerIP(ctx)); err != nil || state != store.NameAllowed {
		s.logger.InfoContext(ctx, "did not send a renewal event for a name that is not allowed", "dns_name", name, "machine_id", m.ID, "error", err)
		return nil
	}
	if err := res.Send(event); err != nil {
		return err
	}
	s.logger.InfoContext(ctx, "sent a renewal event to the client", "dns_name", name)
	return nil
}

// approved returns PermissionDenied if the machine id is not approved now, for example after
// an administrator revoked it.
func (s *IssuerService) approved(ctx context.Context, id string) error {
	if s.db == nil {
		return nil
	}
	m, err := store.LookupMachine(ctx, s.db, id)
	switch {
	case errors.Is(err, store.ErrMachineNotFound):
		return status.Error(codes.PermissionDenied, "the machine is not enrolled")
	case err != nil:
		return status.Error(codes.Unavailable, "cannot look up the machine")
	case m.State != store.MachineApproved:
		return status.Error(codes.PermissionDenied, "the machine is "+string(m.State))
	}
	return nil
}

// pemEncodeKey encodes key as a PKCS #8 PEM block. PKCS #8 covers RSA, ECDSA and Ed25519 keys.
func pemEncodeKey(key crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// pemEncodeCerts encodes the certificate chain of cert as concatenated PEM blocks, leaf first.
func pemEncodeCerts(cert tls.Certificate) string {
	var b strings.Builder
	for _, der := range cert.Certificate {
		_ = pem.Encode(
			&b,
			&pem.Block{Type: "CERTIFICATE", Bytes: der},
		) // A strings.Builder does not return write errors.
	}
	return b.String()
}

// collectors returns the metrics of the issuer.
func (s *IssuerService) collectors() []prometheus.Collector {
	return []prometheus.Collector{
		s.acmeEvents, s.expiry,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "intercert_renewal_subscribers",
			Help: "Open renewal streams on this replica.",
		}, func() float64 { return float64(s.renewals.count()) }),
	}
}
