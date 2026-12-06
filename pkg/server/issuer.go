package server

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/dnsprovider"
	"github.com/evenh/intercert/pkg/logging"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// IssuerService is the gRPC service that gets certificates for clients.
type IssuerService struct {
	api.UnimplementedCertificateIssuerServiceServer

	magic     *certmagic.Config
	cache     *certmagic.Cache
	renewals  *renewalSubscriptions
	allowlist *allowlist
	logger    *slog.Logger
}

// keyType is the type of the private keys of new certificates. ECDSA P-384 follows CNSA 1.0
// and the recommendation of Let's Encrypt (https://letsencrypt.org/2026/12/03/crypto-algorithms).
// A renewal makes a new key, so existing certificates change to this type at their next renewal.
// CertMagic after v0.25.6 also uses P-384 by default (commit a40b9df). The explicit value keeps
// the key type the same if the default changes again.
const keyType = certmagic.P384

// NewIssuerService returns an IssuerService for config. All replicas must use the same storage.
func NewIssuerService(
	config *config.ServerConfig,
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
		OnEvent:    renewals.publish,
	})

	acmeIssuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA:                      config.Directory,
		Email:                   config.Email,
		Agreed:                  config.Agree,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		Logger:                  cmLogger.Named("acme"),
		DNS01Solver: &certmagic.DNS01Solver{
			DNSProvider: dnsProvider,
			Logger:      cmLogger.Named("dnsprovider"),
			TTL:         time.Minute,
		},
	})
	magic.Issuers = []certmagic.Issuer{acmeIssuer}

	issuer := &IssuerService{
		renewals:  renewals,
		magic:     magic,
		cache:     cache,
		logger:    issuerLogger,
		allowlist: newAllowlist(config.Domains, logger.With("component", "allowlist")),
	}

	issuerLogger.Info("configured the certificate issuer service",
		slog.String("acme_directory", config.Directory),
		slog.String("key_type", string(keyType)),
	)

	return issuer, nil
}

// IssueCert gets a certificate for an allowed DNS name and returns it with its private key.
func (s *IssuerService) IssueCert(ctx context.Context, req *api.IssueCertRequest) (*api.IssueCertResponse, error) {
	// TODO: Authenticate the caller from ctx.
	dnsName := req.GetDnsName()
	s.logClient(ctx, "IssueCert("+dnsName+")")
	reqLog := s.logger.With(slog.String("dns_name", dnsName))
	reqLog.InfoContext(ctx, "received a certificate request")

	if err := s.allowlist.isDNSNameAllowed(dnsName); err != nil {
		reqLog.WarnContext(ctx, "the DNS name is not allowed", slog.Any("error", err))
		return nil, err
	}

	// ManageSync gets the certificate from the CA, or from storage when it is already there.
	if err := s.magic.ManageSync(ctx, []string{dnsName}); err != nil {
		reqLog.WarnContext(ctx, "cannot get the certificate", slog.Any("error", err))
		return nil, err
	}

	cert, err := s.magic.CacheManagedCertificate(ctx, dnsName)
	if err != nil {
		reqLog.WarnContext(ctx, "cannot load the managed certificate", slog.Any("error", err))
		return nil, errors.New("cannot load the certificate")
	}

	privateKey, err := pemEncodeKey(cert.PrivateKey)
	if err != nil {
		reqLog.WarnContext(ctx, "cannot encode the private key", slog.Any("error", err))
		return nil, errors.New("cannot encode the private key")
	}

	reqLog.InfoContext(ctx, "sent the certificate and private key to the client")
	return &api.IssueCertResponse{
		Certificate: pemEncodeCerts(cert.Certificate),
		PrivateKey:  string(privateKey),
		Names:       cert.Names,
	}, nil
}

// Ping returns "pong". Clients use it to make sure that the server is available.
func (s *IssuerService) Ping(ctx context.Context, _ *api.PingRequest) (*api.PingResponse, error) {
	s.logClient(ctx, "Ping")
	return &api.PingResponse{Msg: "pong"}, nil
}

// OnCertificateRenewal sends an event to the client each time the server renews one of the
// requested certificates. The stream stays open until the client closes it.
func (s *IssuerService) OnCertificateRenewal(
	req *api.OnCertificateRenewalRequest,
	res api.CertificateIssuerService_OnCertificateRenewalServer,
) error {
	ctx := res.Context()
	s.logClient(ctx, "OnCertificateRenewal")
	events, unsubscribe := s.renewals.subscribe(req.GetDnsNames())
	defer unsubscribe()
	// The header tells the client that the subscription is live before the first event.
	if err := res.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case name := <-events:
			if err := res.Send(&api.OnCertificateRenewalResponse{DnsName: name}); err != nil {
				return err
			}
			s.logger.InfoContext(ctx, "sent a renewal event to the client", "dns_name", name)
		}
	}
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

// logClient logs the peer address and User-Agent of a gRPC call.
// TODO: Replace with a logging interceptor.
func (s *IssuerService) logClient(ctx context.Context, operation string) {
	md, mdOK := metadata.FromIncomingContext(ctx)
	peerInfo, pOK := peer.FromContext(ctx)
	if mdOK && pOK {
		s.logger.InfoContext(ctx, "client call",
			"peer", peerInfo.Addr.String(),
			"user_agent", md["user-agent"],
			"operation", operation,
		)
	}
}
