package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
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

// IssuerService issues certificates to clients.
type IssuerService struct {
	api.UnimplementedCertificateIssuerServiceServer

	client    *certmagic.Config
	cache     *certmagic.Cache
	renewals  *renewalSubscriptions
	whitelist *whitelist
	logger    *slog.Logger
}

// NewIssuerService constructs a new instance with a predefined config.
func NewIssuerService(config *config.ServerConfig, userAgent string, logger *slog.Logger) (*IssuerService, error) {
	dnsProvider, err := dnsprovider.GetProvider(config.DNSProvider)
	if err != nil {
		return nil, fmt.Errorf("configure DNS provider: %w", err)
	}

	certmagic.UserAgent = userAgent
	issuerLogger := logger.With("component", "issuer")
	cmLogger := logging.CertMagicLogger(issuerLogger).Named("certmagic")
	storage := createLocalStorage(config.Storage)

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
		client:    magic,
		cache:     cache,
		logger:    issuerLogger,
		whitelist: newWhitelist(config.Domains, logger.With("component", "whitelist")),
	}

	issuerLogger.Info("certificate issuer service configured",
		slog.String("acme_directory", config.Directory),
		slog.String("storage_path", config.Storage),
	)

	return issuer, nil
}

// IssueCert issues a certificate for a valid request.
func (s *IssuerService) IssueCert(ctx context.Context, req *api.IssueCertRequest) (*api.IssueCertResponse, error) {
	// TODO: Validate auth in context
	dnsName := req.GetDnsName()
	s.logClient(ctx, "IssueCert("+dnsName+")")

	reqLog := s.logger.With(slog.String("dns_name", dnsName))

	reqLog.InfoContext(ctx, "received certificate request")

	err := s.whitelist.isDNSNameAllowed(dnsName)
	if err != nil {
		reqLog.WarnContext(ctx, "dns name not allowed", slog.Any("error", err))
		return nil, err
	}

	// Hand over to certmagic
	// TODO: Consider ManageAsync
	err = s.client.ManageSync(ctx, []string{dnsName})

	if err != nil {
		reqLog.WarnContext(ctx, "failed to obtain certificate", slog.Any("error", err))
		return nil, err
	}

	cert, err := s.client.CacheManagedCertificate(ctx, dnsName)

	if err != nil {
		reqLog.WarnContext(ctx, "could not obtain certificate from ACME", slog.Any("error", err))
		return nil, errors.New("could not obtain certificate from ACME")
	}

	// PEM-encode private key
	privateKey, err := pemEncodeKey(cert.PrivateKey)

	if err != nil {
		reqLog.WarnContext(ctx, "could not decode private key", slog.Any("error", err))
		return nil, errors.New("could not decode private key")
	}

	response := &api.IssueCertResponse{
		Certificate: pemEncodeCerts(cert.Certificate),
		PrivateKey:  string(privateKey),
		Names:       cert.Names,
	}

	reqLog.InfoContext(ctx, "responding to client with certificate and private key")

	return response, nil
}

// Ping is used to check that the service is alive.
func (s *IssuerService) Ping(ctx context.Context, _ *api.PingRequest) (*api.PingResponse, error) {
	s.logClient(ctx, "Ping")
	// TODO: Auth for ping?
	return &api.PingResponse{Msg: "pong"}, nil
}

// OnCertificateRenewal notifies the client about certificates that has been renewed server side.
func (s *IssuerService) OnCertificateRenewal(
	req *api.OnCertificateRenewalRequest,
	res api.CertificateIssuerService_OnCertificateRenewalServer,
) error {
	s.logClient(res.Context(), "OnCertificateRenewal")
	events, unsubscribe := s.renewals.subscribe(req.GetDnsNames())
	defer unsubscribe()
	// Tell the client the subscription is live before the first event.
	if err := res.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	for {
		select {
		case <-res.Context().Done():
			return res.Context().Err()
		case name := <-events:
			if err := res.Send(&api.OnCertificateRenewalResponse{DnsName: name}); err != nil {
				return err
			}
			s.logger.Info("notified client that certificate has been renewed", "dns_name", name)
		}
	}
}

// from certmagic: encodePrivateKey marshals a EC or RSA private key into a PEM-encoded array of bytes.
func pemEncodeKey(key crypto.PrivateKey) ([]byte, error) {
	var pemType string
	var privKeyBytes []byte

	switch key := key.(type) {
	case *ecdsa.PrivateKey:
		var err error
		pemType = "EC"
		privKeyBytes, err = x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
	case *rsa.PrivateKey:
		pemType = "RSA"
		privKeyBytes = x509.MarshalPKCS1PrivateKey(key)
	}

	privatePemKey := pem.Block{Type: pemType + " PRIVATE KEY", Bytes: privKeyBytes}

	return pem.EncodeToMemory(&privatePemKey), nil
}

// pemEncodeCerts creates a string containing the PEM encoded certificate chain.
func pemEncodeCerts(cert tls.Certificate) string {
	var certificates []string

	for _, blob := range cert.Certificate {
		pemBlock := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: blob,
		})

		certificates = append(certificates, string(pemBlock))
	}

	return strings.Join(certificates, "")
}

// TODO: Middleware.
func (s *IssuerService) logClient(ctx context.Context, operation string) {
	md, mdOK := metadata.FromIncomingContext(ctx)
	peerInfo, pOK := peer.FromContext(ctx)

	if mdOK && pOK {
		s.logger.InfoContext(
			ctx,
			"client call",
			"peer",
			peerInfo.Addr.String(),
			"user_agent",
			md["user-agent"],
			"operation",
			operation,
		)
	}
}

func createLocalStorage(dataDirectory string) certmagic.Storage {
	storage := &certmagic.FileStorage{Path: dataDirectory}

	return storage
}
