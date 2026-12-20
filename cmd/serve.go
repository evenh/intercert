package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/doh"
	"github.com/evenh/intercert/pkg/server"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const (
	// defaultExpiryCheck is the default interval between two checks for certificates to renew.
	defaultExpiryCheck = 30 * time.Minute
	// defaultIdentityLifetime is the default lifetime of an identity certificate.
	defaultIdentityLifetime = 30 * 24 * time.Hour
	defaultShutdownDelay    = 5 * time.Second
	// defaultResolverPropagationDelay is the wait before the propagation check when the server
	// uses a DNS over HTTPS resolver and the configuration has no delay. DNS providers publish a
	// new record in about a minute: Route 53 says "usually within 60 seconds".
	defaultResolverPropagationDelay = 60 * time.Second
	// defaultHistoryRetention is 90 days. minHistoryRetention is the window of the ACME limits
	// that the Insights page counts.
	defaultHistoryRetention = 90 * 24 * time.Hour
	// defaultDatabaseMaxConns suits up to 9 replicas on a Postgres with 100 connections.
	defaultDatabaseMaxConns = 10
	minHistoryRetention     = 7 * 24 * time.Hour
	// minIdentityLifetime and maxIdentityLifetime limit the identity lifetime.
	minIdentityLifetime = time.Hour
	maxIdentityLifetime = 365 * 24 * time.Hour
)

func init() {
	rootCmd.AddCommand(serveCmd)

	flags := serveCmd.PersistentFlags()
	flags.IntP("port", "p", defaultPort, "TCP port for the gRPC API")
	flags.Bool("agree", false, "Accept the Terms of Service of the ACME CA. The server does not start without it.")
	flags.StringP("directory", "D", "https://acme-staging-v02.api.letsencrypt.org/directory", "URL of the ACME directory")
	flags.String("eab-key-id", "", "Key ID of the External Account Binding, for a CA such as DigiCert")
	flags.String("eab-mac-key-file", "", "File with the base64url-encoded MAC key of the External Account Binding")
	flags.StringP("dns-provider", "P", "", "DNS provider for DNS-01 challenges (digitalocean, route53, clouddns)")
	flags.StringSliceP("domains", "d", nil, "Domain allowlist: the domains that the server issues certificates for, and the names under them")
	flags.StringP("email", "e", "", "Contact email for the ACME account")
	flags.String("database-url", "", "Postgres connection URL. The database keeps all server state")
	flags.Int("database-max-connections", defaultDatabaseMaxConns, "The most connections of one replica to the database")
	flags.String("encryption-key-file", "", "File with the base64-encoded 32-byte key that encrypts stored values (openssl rand -base64 32)")
	flags.String("previous-encryption-key-file", "",
		"File with the encryption key before a key rotation. The server can decrypt values with it, but does not encrypt with it")
	flags.String("hostname", "", "DNS name of the server. Without --tls-cert-file, the server gets its own certificate for this name")
	flags.String("tls-cert-file", "", "PEM file with the server certificate, for example from cert-manager")
	flags.String("tls-key-file", "", "PEM file with the private key of the server certificate")
	flags.String("identity-ca-cert-file", "",
		"PEM file with the identity CA certificate. Without it, the server makes a CA and keeps it in the database")
	flags.String("identity-ca-key-file", "", "PEM file with the private key of the identity CA")
	flags.Duration("identity-lifetime", defaultIdentityLifetime,
		"Lifetime of a machine identity certificate, from 1h to 8760h. The client renews it at 2/3 of the lifetime")
	flags.DurationP("expiry", "x", defaultExpiryCheck, "Interval between two checks for certificates to renew")
	flags.Duration("history-retention", defaultHistoryRetention,
		"How long the database keeps the audit, the ACME events and the orders of the machines. Not less than 168h (7 days)")
	flags.String("http-addr", ":6301", "Address of the HTTP listener for the web UI, /healthz and /readyz")
	flags.String("metrics-addr", ":6302", "Address of the /metrics listener. If empty, the listener is off")
	flags.Duration("shutdown-delay", defaultShutdownDelay, "Time between SIGTERM and the stop of the gRPC listener. In this time /readyz gives 503")
	flags.StringSlice("trusted-proxies", nil, "Networks (CIDR) that can send a PROXY v2 header. Without it, the server refuses each header")
	flags.Duration("dns-propagation-delay", 0, "Time to wait after the server writes a DNS-01 record and before it checks propagation")
	flags.String("slack-webhook-url-file", "",
		"File with the URL of a Slack incoming webhook. If set, the server sends a message when an administrator must act")
	flags.String("dns-over-https", "",
		"URL of a DNS over HTTPS resolver. If set, the DNS queries of CertMagic and of the ACME client go to this resolver")

	bindFlags(serveCmd, "server")
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start a server",
	Long:  `Start the server. The server gets certificates from the ACME CA and delivers them to clients.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		logStart(logger, "serve")
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		c := config.ServerConfig{
			Port:                      viper.GetInt("server.port"),
			HTTPAddr:                  viper.GetString("server.http-addr"),
			MetricsAddr:               viper.GetString("server.metrics-addr"),
			ShutdownDelay:             viper.GetDuration("server.shutdown-delay"),
			Agree:                     viper.GetBool("server.agree"),
			Directory:                 viper.GetString("server.directory"),
			EABKeyID:                  viper.GetString("server.eab-key-id"),
			EABMACKeyFile:             viper.GetString("server.eab-mac-key-file"),
			DNSProvider:               viper.GetString("server.dns-provider"),
			Domains:                   viper.GetStringSlice("server.domains"),
			Email:                     viper.GetString("server.email"),
			DatabaseURL:               viper.GetString("server.database-url"),
			DatabaseMaxConns:          viper.GetInt("server.database-max-connections"),
			EncryptionKeyFile:         viper.GetString("server.encryption-key-file"),
			PreviousEncryptionKeyFile: viper.GetString("server.previous-encryption-key-file"),
			ExpiryCheckAt:             viper.GetDuration("server.expiry"),
			HistoryRetention:          viper.GetDuration("server.history-retention"),

			Hostname:           viper.GetString("server.hostname"),
			TLSCertFile:        viper.GetString("server.tls-cert-file"),
			TLSKeyFile:         viper.GetString("server.tls-key-file"),
			IdentityCACertFile: viper.GetString("server.identity-ca-cert-file"),
			IdentityCAKeyFile:  viper.GetString("server.identity-ca-key-file"),
			IdentityLifetime:   viper.GetDuration("server.identity-lifetime"),

			DNSPropagationDelay: viper.GetDuration("server.dns-propagation-delay"),
			SlackWebhookURLFile: viper.GetString("server.slack-webhook-url-file"),
		}
		for _, s := range viper.GetStringSlice("server.trusted-proxies") {
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("server.trusted-proxies: %w", err)
			}
			c.TrustedProxies = append(c.TrustedProxies, prefix.Masked())
		}
		var err error
		if c.OIDC, err = oidcConfig(); err != nil {
			return err
		}
		if c.OIDC.Issuer != "" && c.OIDC.ClientID == "" {
			return errors.New("server.oidc.client-id must be set with server.oidc.issuer")
		}
		if err = validateServerConfig(&c); err != nil {
			return err
		}
		if dohURL := viper.GetString("server.dns-over-https"); dohURL != "" {
			// The proxy runs until Run returns, so DNS also works in the shutdown delay.
			dnsCtx, stopDNS := context.WithCancel(context.WithoutCancel(ctx))
			defer stopDNS()
			proxy, dohErr := doh.Start(dnsCtx, dohURL, logger.With("component", "doh"))
			if dohErr != nil {
				return dohErr
			}
			c.DNSResolver = proxy.Addr
			if c.DNSPropagationDelay == 0 {
				// The resolver keeps a "not found" answer for the SOA minimum time of the zone. A query
				// before the DNS provider has the record can then fail for a long time.
				c.DNSPropagationDelay = defaultResolverPropagationDelay
				logger.Info("the server waits before it queries the DNS-01 record, because it uses a DNS over HTTPS resolver",
					"dns_propagation_delay", c.DNSPropagationDelay.String())
			}
		}
		return server.Run(ctx, &c, userAgent(), logger)
	},
}

// oidcConfig reads server.oidc. An unknown key is an error. Each key can also come from the
// environment, for example INTERCERT_SERVER_OIDC_CLIENT_ID.
func oidcConfig() (config.OIDC, error) {
	var c config.OIDC
	if err := viper.UnmarshalKey("server.oidc", &c, func(dc *mapstructure.DecoderConfig) {
		dc.ErrorUnused = true
	}); err != nil {
		return config.OIDC{}, fmt.Errorf("read server.oidc: %w", err)
	}
	// UnmarshalKey does not read the environment. Get does.
	c.Issuer = viper.GetString("server.oidc.issuer")
	c.ClientID = viper.GetString("server.oidc.client-id")
	c.Audience = viper.GetString("server.oidc.audience")
	c.Scope = viper.GetString("server.oidc.scope")
	c.ClientSecretFile = viper.GetString("server.oidc.client-secret-file")
	c.PublicURL = viper.GetString("server.oidc.public-url")
	c.RoleClaim = viper.GetString("server.oidc.role-claim")
	c.AdminRoles = viper.GetStringSlice("server.oidc.admin-roles")
	c.ViewerRoles = viper.GetStringSlice("server.oidc.viewer-roles")
	return c, nil
}

// validateServerConfig returns an error that tells the first missing or inconsistent value.
// Each flag is also a key under "server" in the configuration file.
func validateServerConfig(c *config.ServerConfig) error {
	switch {
	case c.DatabaseURL == "" || c.EncryptionKeyFile == "":
		return errors.New("set --database-url and --encryption-key-file")
	case len(c.Domains) == 0:
		// An empty allowlist allows all names, so the server must not start without one.
		return errors.New("set --domains, the domain allowlist")
	case !c.Agree:
		return errors.New("accept the ACME Terms of Service with --agree")
	case c.Email == "":
		// CertMagic #420: concurrent requests without an email can make an ACME account with
		// the email "default".
		return errors.New("set --email, the contact email for the ACME account")
	case (c.EABKeyID == "") != (c.EABMACKeyFile == ""):
		return errors.New("set both --eab-key-id and --eab-mac-key-file, or neither")
	case (c.TLSCertFile == "") != (c.TLSKeyFile == ""):
		return errors.New("set both --tls-cert-file and --tls-key-file, or neither")
	case (c.IdentityCACertFile == "") != (c.IdentityCAKeyFile == ""):
		return errors.New("set both --identity-ca-cert-file and --identity-ca-key-file, or neither")
	case c.TLSCertFile == "" && c.Hostname == "":
		return errors.New("set --hostname, or --tls-cert-file and --tls-key-file")
	case c.IdentityLifetime < minIdentityLifetime || c.IdentityLifetime > maxIdentityLifetime:
		return fmt.Errorf("--identity-lifetime is %s, it must be from %s to %s", c.IdentityLifetime, minIdentityLifetime, maxIdentityLifetime)
	case c.HistoryRetention < minHistoryRetention:
		return fmt.Errorf("--history-retention is %s, it must be %s or more", c.HistoryRetention, minHistoryRetention)
	default:
		return nil
	}
}
