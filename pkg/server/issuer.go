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
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/dnsprovider"
	"github.com/evenh/intercert/pkg/logging"
	"github.com/evenh/intercert/pkg/store"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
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
	db       *sql.DB
	logger   *slog.Logger

	acmeEvents *prometheus.CounterVec
	notify     *notifier // Nil if the messages are off.

	obtains singleflight.Group // Concurrent requests for one name share one ManageSync.
}

// pemCertificate is the type of the PEM block of a certificate.
const pemCertificate = "CERTIFICATE"

// presenceInterval is the time between two records of a connected machine. It is less than the
// online window of the admin API, so a connected machine is always online.
const presenceInterval = 20 * time.Second

// newOrdersPerHour limits the new ACME orders of one machine. A new order is a name without a
// certificate in storage. The database holds the count, so all replicas share the limit. The
// ACME CA limits new certificates for each registered domain, and all machines share that limit.
const newOrdersPerHour = 10

// keyType is the type of the private keys of new certificates. ECDSA P-384 follows CNSA 1.0
// and the recommendation of Let's Encrypt (https://letsencrypt.org/2026/12/03/crypto-algorithms).
// A renewal makes a new key, so existing certificates change to this type at their next renewal.
// CertMagic after v0.25.6 also uses P-384 by default (commit a40b9df). The explicit value keeps
// the key type the same if the default changes again.
const keyType = certmagic.P384

// NewIssuerService returns an IssuerService for config. All replicas must use the same storage
// and database. The policy keeps its decisions in db.
func NewIssuerService(
	cfg *config.ServerConfig,
	db *sql.DB,
	storage certmagic.Storage,
	userAgent string,
	logger *slog.Logger,
) (*IssuerService, error) {
	dnsProvider, err := dnsprovider.New(cfg.DNSProvider)
	if err != nil {
		return nil, fmt.Errorf("configure DNS provider: %w", err)
	}

	certmagic.UserAgent = userAgent
	issuerLogger := logger.With("component", "issuer")
	cmLogger := logging.CertMagicLogger(issuerLogger).Named("certmagic")

	renewals := &renewalSubscriptions{}
	renewals.notify = func(ctx context.Context, dnsName string) error {
		notifyErr := store.Notify(ctx, db, store.ChannelRenewed, dnsName)
		if notifyErr != nil {
			issuerLogger.WarnContext(ctx, "cannot notify the other replicas about a renewal", "dns_name", dnsName, "error", notifyErr)
		}
		return notifyErr
	}
	checks := &machineChecks{streams: renewals, notify: func(ctx context.Context, channel, payload string) error {
		return store.Notify(ctx, db, channel, payload)
	}}
	acmeEvents := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "intercert_acme_events_total",
		Help: "CertMagic events on this replica, for example cert_obtained and cert_failed.",
	}, []string{logEvent})
	notify, err := newNotifier(cfg, db, logger)
	if err != nil {
		return nil, err
	}
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		RenewCheckInterval: cfg.ExpiryCheckAt,
		Logger:             cmLogger,
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})
	magic = certmagic.New(cache, certmagic.Config{
		Logger:    cmLogger,
		KeySource: certmagic.StandardKeyGenerator{KeyType: keyType},
		Storage:   storage,
		OnEvent: func(ctx context.Context, event string, data map[string]any) error {
			acmeEvents.WithLabelValues(event).Inc()
			if pauseErr := pauseBeforeOrder(ctx, db, issuerLogger, event, data); pauseErr != nil {
				return pauseErr
			}
			if skipErr := skipUnusedRenewal(ctx, db, cache, cfg.Hostname, issuerLogger, event, data); skipErr != nil {
				return skipErr
			}
			if admitErr := admitOrder(ctx, db, issuerLogger, event, data); admitErr != nil {
				return admitErr
			}
			trackOrder(ctx, issuerLogger, event, data)
			recordACMEEvent(ctx, db, notify, issuerLogger, event, data)
			if event == eventObtained {
				recordCertificate(ctx, db, magic, issuerLogger, data)
			}
			return renewals.publish(ctx, event, data)
		},
	})

	template, err := acmeTemplate(cfg, dnsProvider, cmLogger)
	if err != nil {
		return nil, err
	}
	acmeIssuer := certmagic.NewACMEIssuer(magic, template)
	magic.Issuers = []certmagic.Issuer{acmeIssuer}

	issuer := &IssuerService{
		acmeEvents: acmeEvents,
		notify:     notify,
		renewals:   renewals,
		checks:     checks,
		db:         db,
		magic:      magic,
		cache:      cache,
		logger:     issuerLogger,
		policy: &policy{
			load:      policyLoader(db),
			allowlist: newAllowlist(cfg.Domains, logger.With("component", "allowlist")),
			db:        db,
		},
	}

	if cfg.TLSCertFile == "" {
		issuer.policy.serverName = strings.ToLower(cfg.Hostname)
	}
	issuerLogger.Info("configured the certificate issuer service",
		slog.String("acme_directory", cfg.Directory),
		slog.Bool("external_account", acmeIssuer.ExternalAccount != nil),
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
func newDNSSolver(cfg *config.ServerConfig, provider certmagic.DNSProvider, logger *zap.Logger) *certmagic.DNS01Solver {
	s := &certmagic.DNS01Solver{
		DNSProvider: provider,
		Logger:      logger,
		TTL:         time.Minute,
		// CertMagic #427: the propagation check can pass when only one authoritative
		// nameserver has the record. A delay gives the other nameservers time.
		PropagationDelay: cfg.DNSPropagationDelay,
	}
	if cfg.DNSResolver != "" {
		s.Resolvers = []string{cfg.DNSResolver}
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

	if err := s.authorizeName(ctx, reqLog, m, dnsName); err != nil {
		return nil, err
	}

	// A name without a certificate in storage needs a new ACME order. Another error, for
	// example a save of the certificate on another replica, is not a new order. A certificate that
	// is in storage and has not expired needs no order. CertMagic already manages it, because the
	// load puts it in the cache.
	cert, err := s.magic.CacheManagedCertificate(ctx, dnsName)
	if errors.Is(err, fs.ErrNotExist) {
		if orderErr := s.allowNewOrder(ctx, reqLog, m.ID, dnsName); orderErr != nil {
			return nil, orderErr
		}
	}
	if err != nil || cert.Expired() {
		if err = s.obtain(ctx, dnsName); err != nil {
			reqLog.WarnContext(ctx, "cannot get the certificate", slog.Any("error", err))
			return nil, status.Error(codes.Unavailable, "cannot get the certificate")
		}
		if cert, err = s.loadManaged(ctx, dnsName); err != nil {
			reqLog.WarnContext(ctx, "cannot load the managed certificate", slog.Any("error", err))
			return nil, status.Error(codes.Unavailable, "cannot load the certificate")
		}
		// The order can take minutes, and the machine can lose its access in that time. The cache of
		// the authenticator and the first decision can be old now, so the decision is made again from
		// the database before the response has the private key. Without an order, the first
		// decision is new enough.
		fresh, freshErr := s.approvedMachine(ctx, m.ID)
		if freshErr != nil {
			reqLog.WarnContext(ctx, "the machine lost its access during the request", slog.Any("error", freshErr))
			return nil, freshErr
		}
		if err = s.authorizeName(ctx, reqLog, fresh, dnsName); err != nil {
			return nil, err
		}
	}

	privateKey, err := pemEncodeKey(cert.PrivateKey)
	if err != nil {
		reqLog.ErrorContext(ctx, "cannot encode the private key", slog.Any("error", err))
		return nil, status.Error(codes.Internal, "cannot encode the private key")
	}

	reqLog.InfoContext(ctx, "sent the certificate and private key to the client")
	return &api.IssueCertResponse{
		Certificate: pemEncodeCerts(cert.Certificate),
		PrivateKey:  string(privateKey),
		Names:       cert.Names,
	}, nil
}

// authorizeName returns nil if the policy allows dnsName for the machine m now. Otherwise it returns
// the gRPC error for the client.
func (s *IssuerService) authorizeName(ctx context.Context, reqLog *slog.Logger, m store.Machine, dnsName string) error {
	state, err := s.policy.authorize(ctx, m, dnsName, peerIP(ctx))
	switch {
	case errors.Is(err, store.ErrTooManyPending):
		reqLog.WarnContext(ctx, "the machine has too many pending names")
		return status.Error(codes.ResourceExhausted, err.Error())
	case err != nil:
		reqLog.ErrorContext(ctx, "cannot authorize the DNS name", slog.Any("error", err))
		return status.Error(codes.Unavailable, "cannot authorize the DNS name")
	case state == store.NamePending:
		reqLog.InfoContext(ctx, "the DNS name waits for an administrator")
		return status.Errorf(codes.FailedPrecondition, "%s waits for approval by an administrator", dnsName)
	case state != store.NameAllowed:
		reqLog.WarnContext(ctx, "the policy denies the DNS name")
		return status.Errorf(codes.PermissionDenied, "the policy denies %s for this machine", dnsName)
	}
	return nil
}

// Ping tells a client that the server is available. The response has the settings that a client
// uses, so a change of the settings reaches each client with its next ping.
func (s *IssuerService) Ping(ctx context.Context, _ *api.PingRequest) (*api.PingResponse, error) {
	res := &api.PingResponse{}
	// A failure does not fail the ping. The client keeps the value that it has.
	settings, err := store.LoadSettings(ctx, s.db)
	if err != nil {
		s.logger.WarnContext(ctx, "cannot read the settings for a ping", "error", err)
		return res, nil
	}
	res.ReconcileIntervalSeconds = int64(settings.ReconcileInterval / time.Second)
	return res, nil
}

// obtainTimeout limits one ACME order for a name, with the DNS-01 challenge and the wait for
// the DNS propagation.
const obtainTimeout = 10 * time.Minute

// obtain gets the certificate of dnsName from the CA, or from storage when it is already there.
// Concurrent requests for one name share one ManageSync, so that each waits for one storage
// lock. The shared order runs without the cancel of the request that started it. If that
// machine stops waiting, the order continues for the machines that still wait, and the CA does
// not see an order that stops half way. A caller that stops waiting returns at once.
func (s *IssuerService) obtain(ctx context.Context, dnsName string) error {
	result := s.obtains.DoChan(strings.ToLower(dnsName), func() (any, error) {
		obtainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), obtainTimeout)
		defer cancel()
		return nil, s.magic.ManageSync(obtainCtx, []string{dnsName})
	})
	select {
	case r := <-result:
		return r.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

const (
	// loadAttempts and loadDelay limit the retries of loadManaged.
	loadAttempts = 5
	loadDelay    = 100 * time.Millisecond
)

// loadManaged returns the certificate of dnsName from storage. CertMagic saves the certificate
// and its private key with separate writes. A load on one replica during a save on another
// replica can read the new certificate with the old key. The load tries again a few times.
// ponytail: a retry loop. Reads that take the storage lock would remove the wait, but cost a
// lock for each request.
func (s *IssuerService) loadManaged(ctx context.Context, dnsName string) (certmagic.Certificate, error) {
	var (
		cert certmagic.Certificate
		err  error
	)
	for attempt := range loadAttempts {
		if cert, err = s.magic.CacheManagedCertificate(ctx, dnsName); err == nil {
			return cert, nil
		}
		select {
		case <-ctx.Done():
			return cert, ctx.Err()
		case <-time.After(loadDelay * time.Duration(attempt+1)):
		}
	}
	return cert, err
}

// renewCertificate renews the certificate of dnsName now. If the renewal works, CertMagic emits
// the renewal event, and publish sends it to all replicas.
func (s *IssuerService) renewCertificate(ctx context.Context, dnsName string) error {
	return s.magic.RenewCertSync(ctx, dnsName, true)
}

// revokeCertificate revokes cert at the CA with the reason keyCompromise (RFC 5280). The issuer of
// CertMagic signs the request with the ACME account key, which ordered the certificate.
func (s *IssuerService) revokeCertificate(ctx context.Context, cert *x509.Certificate) error {
	// The server has one issuer (see NewIssuerService).
	revoker, ok := s.magic.Issuers[0].(certmagic.Revoker)
	if !ok {
		return errors.New("the issuer cannot revoke a certificate")
	}
	res := certmagic.CertificateResource{CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: cert.Raw})}
	if err := revoker.Revoke(ctx, res, acme.ReasonKeyCompromise); err != nil {
		return fmt.Errorf("revoke the certificate: %w", err)
	}
	return nil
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
			if err := s.markSeen(ctx, m.ID); err != nil {
				return err
			}
		case event, open := <-events:
			batch, open := waiting(events, event, open)
			if err := s.sendEvents(ctx, res, m, batch); err != nil {
				return err
			}
			if !open {
				return s.streamClosed(ctx, m.ID)
			}
		}
	}
}

// streamClosed returns the error that ends a closed renewal stream of the machine. An
// administrator denied, revoked or deleted the machine, or the queue of the stream was full. Then
// the client connects again and reconciles.
func (s *IssuerService) streamClosed(ctx context.Context, machineID string) error {
	if err := s.approved(ctx, machineID); err != nil {
		return err
	}
	return status.Error(codes.Unavailable, "the client is too slow, connect again")
}

// markSeen records that the machine is connected. An open stream has no other call, so the
// administrator would see the machine as offline. A machine that an administrator deleted or
// that is not approved any more gets an error, so that the stream ends. A database failure only
// logs, and the next tick tries again.
func (s *IssuerService) markSeen(ctx context.Context, machineID string) error {
	m, err := store.SeenMachine(ctx, s.db, machineID, "")
	switch {
	case errors.Is(err, store.ErrMachineNotFound):
		return status.Error(codes.PermissionDenied, "the machine is not known")
	case err != nil:
		s.logger.WarnContext(ctx, "cannot record that the machine is connected", "machine_id", machineID, "error", err)
	case m.State != store.MachineApproved:
		return status.Error(codes.PermissionDenied, "the machine is not approved")
	}
	return nil
}

// waiting returns first and the other events that wait in the queue now, without duplicates.
// A reconcile puts an event for each name in the queue, and one batch reads the policy only once.
// open is false if the queue is closed.
func waiting(
	events <-chan *api.OnCertificateRenewalResponse,
	first *api.OnCertificateRenewalResponse,
	open bool,
) ([]*api.OnCertificateRenewalResponse, bool) {
	if !open {
		return nil, false
	}
	// Two events are equal if they have the same name and check ID.
	type key struct{ name, check string }
	batch := []*api.OnCertificateRenewalResponse{first}
	seen := map[key]bool{{first.GetDnsName(), first.GetCheckId()}: true}
	for {
		select {
		case event, ok := <-events:
			if !ok {
				return batch, false
			}
			if k := (key{event.GetDnsName(), event.GetCheckId()}); !seen[k] {
				seen[k] = true
				batch = append(batch, event)
			}
		default:
			return batch, true
		}
	}
}

// sendEvents sends the events to the machine m if the machine is still approved and the policy
// allows the name of each renewal event.
func (s *IssuerService) sendEvents(
	ctx context.Context,
	res api.CertificateIssuerService_OnCertificateRenewalServer,
	m store.Machine,
	events []*api.OnCertificateRenewalResponse,
) error {
	if len(events) == 0 {
		return nil
	}
	// A revoke closes the stream with a notification. A notification can be lost, so each batch
	// reads the state again.
	if err := s.approved(ctx, m.ID); err != nil {
		s.logger.WarnContext(ctx, "closed the renewal stream of a machine that is not approved", "machine_id", m.ID, "error", err)
		return err
	}
	// The policy applies at each batch, so a change of the policy applies at once.
	pol, err := s.policy.current(ctx)
	if err != nil {
		// End the stream, so that the client connects again and reconciles. A dropped event
		// would wait for the next reconcile.
		s.logger.WarnContext(ctx, "cannot load the policy, closed the stream", "machine_id", m.ID, "error", err)
		return status.Error(codes.Unavailable, "cannot load the policy")
	}
	for _, event := range events {
		if err = s.sendEvent(ctx, res, pol, m, event); err != nil {
			return err
		}
	}
	return nil
}

// sendEvent sends event to the machine m if pol allows the name of a renewal event.
func (s *IssuerService) sendEvent(
	ctx context.Context,
	res api.CertificateIssuerService_OnCertificateRenewalServer,
	pol *policy,
	m store.Machine,
	event *api.OnCertificateRenewalResponse,
) error {
	if event.GetCheckId() != "" {
		if err := res.Send(event); err != nil {
			return err
		}
		s.logger.InfoContext(ctx, "sent a check request to the client", "dns_name", event.GetDnsName(), "machine_id", m.ID)
		return nil
	}
	name := event.GetDnsName()
	allowed, err := pol.allowed(ctx, m, name, peerIP(ctx))
	if err != nil {
		s.logger.WarnContext(ctx, "cannot authorize a renewal event, closed the stream", "dns_name", name, "machine_id", m.ID, "error", err)
		return status.Error(codes.Unavailable, "cannot authorize the DNS name")
	}
	if !allowed {
		s.logger.InfoContext(ctx, "did not send a renewal event for a name that is not allowed", "dns_name", name, "machine_id", m.ID)
		return nil
	}
	if err = res.Send(event); err != nil {
		return err
	}
	s.logger.InfoContext(ctx, "sent a renewal event to the client", "dns_name", name)
	return nil
}

// approved returns PermissionDenied if the machine id is not approved now, for example after
// an administrator revoked it.
func (s *IssuerService) approved(ctx context.Context, id string) error {
	_, err := s.approvedMachine(ctx, id)
	return err
}

// approvedMachine returns the machine id from the database, not from a cache. It returns the same
// errors as approved.
func (s *IssuerService) approvedMachine(ctx context.Context, id string) (store.Machine, error) {
	m, err := store.LookupMachine(ctx, s.db, id)
	switch {
	case errors.Is(err, store.ErrMachineNotFound):
		return m, status.Error(codes.PermissionDenied, "the machine is not enrolled")
	case err != nil:
		return m, status.Error(codes.Unavailable, "cannot look up the machine")
	case m.State != store.MachineApproved:
		return m, status.Error(codes.PermissionDenied, "the machine is "+string(m.State))
	}
	return m, nil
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
			&pem.Block{Type: pemCertificate, Bytes: der},
		) // A strings.Builder does not return write errors.
	}
	return b.String()
}

// collectors returns the metrics of the issuer.
func (s *IssuerService) collectors() []prometheus.Collector {
	c := []prometheus.Collector{
		s.acmeEvents,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "intercert_renewal_subscribers",
			Help: "Open renewal streams on this replica.",
		}, func() float64 { return float64(s.renewals.count()) }),
	}
	if s.notify != nil {
		c = append(c, s.notify.results)
	}
	return c
}

// allowNewOrder returns a gRPC error if a new ACME order of the machine for the name is not
// possible now: the name waits after a failed order, an order would break a rate limit, or the
// machine started too many orders. The check of the CA comes first, so that a request that the
// server refuses for the CA does not use the count of the machine.
func (s *IssuerService) allowNewOrder(ctx context.Context, reqLog *slog.Logger, machineID, dnsName string) error {
	// The count of all replicas is in the database, so the server does not use up a limit of the CA.
	why, err := acmeBlocked(ctx, s.db, dnsName, false)
	if err != nil {
		reqLog.WarnContext(ctx, "cannot count the ACME orders", slog.Any("error", err))
	} else if why != "" {
		reqLog.WarnContext(ctx, "a new ACME order would break a rate limit", slog.String("reason", why))
		return status.Errorf(codes.ResourceExhausted, "the server cannot order a certificate for %s now: %s", dnsName, why)
	}
	allowed, err := store.AllowOrder(ctx, s.db, machineID, dnsName, newOrdersPerHour, time.Hour)
	if err != nil {
		reqLog.ErrorContext(ctx, "cannot count the new ACME orders of the machine", slog.Any("error", err))
		return status.Error(codes.Unavailable, "cannot count the new orders")
	}
	if !allowed {
		reqLog.WarnContext(ctx, "the machine started too many new ACME orders")
		return status.Errorf(codes.ResourceExhausted, "a machine can ask for at most %d new names in one hour", newOrdersPerHour)
	}
	return nil
}

// acmeTemplate returns the configuration of the ACME issuer: DNS-01 only, and the External
// Account Binding of cfg if it has one.
func acmeTemplate(cfg *config.ServerConfig, dnsProvider certmagic.DNSProvider, cmLogger *zap.Logger) (certmagic.ACMEIssuer, error) {
	template := certmagic.ACMEIssuer{
		CA:                      cfg.Directory,
		Email:                   cfg.Email,
		Agreed:                  cfg.Agree,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		Logger:                  cmLogger.Named("acme"),
		DNS01Solver:             newDNSSolver(cfg, dnsProvider, cmLogger.Named("dnsprovider")),
		// The ACME client finds the address of the CA with this DNS server. Empty means the
		// system resolver.
		Resolver: cfg.DNSResolver,
		// The smallest chain has the leaf and the intermediate only, without cross-signed
		// roots. The clients of the machines must trust the root of the intermediate.
		PreferredChains: certmagic.ChainPreference{Smallest: new(true)},
	}
	if cfg.EABKeyID != "" {
		mac, err := os.ReadFile(cfg.EABMACKeyFile)
		if err != nil {
			return certmagic.ACMEIssuer{}, fmt.Errorf("read the EAB MAC key: %w", err)
		}
		template.ExternalAccount = &acme.EAB{KeyID: cfg.EABKeyID, MACKey: strings.TrimSpace(string(mac))}
	}
	return template, nil
}
