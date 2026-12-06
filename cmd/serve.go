package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/server"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const (
	// defaultExpiryCheck is the default interval between two checks for certificates to renew.
	defaultExpiryCheck = 30 * time.Minute
	// defaultIdentityLifetime is the default lifetime of an identity certificate.
	defaultIdentityLifetime = 30 * 24 * time.Hour
	// minIdentityLifetime and maxIdentityLifetime limit the identity lifetime.
	minIdentityLifetime = time.Hour
	maxIdentityLifetime = 365 * 24 * time.Hour
)

func init() {
	rootCmd.AddCommand(serveCmd)

	flags := serveCmd.PersistentFlags()
	flags.IntP("port", "p", defaultPort, "TCP port for the gRPC API")
	flags.Bool("agree", false,
		"Accept the Terms of Service of the ACME CA. The server does not start without it.")
	flags.StringP(
		"directory",
		"D",
		"https://acme-staging-v02.api.letsencrypt.org/directory",
		"URL of the ACME directory",
	)
	flags.StringP("dns-provider", "P", "", "DNS provider for DNS-01 challenges (digitalocean)")
	flags.StringSliceP("domains", "d", nil, "Domain allowlist: base domains that the server issues certificates for")
	flags.StringP("email", "e", "", "Contact email for the ACME account")
	flags.String("database-url", "", "Postgres connection URL. The database keeps all server state")
	flags.String("encryption-key-file", "",
		"File with the base64-encoded 32-byte key that encrypts stored values (openssl rand -base64 32)")
	flags.String("hostname", "",
		"DNS name of the server. Without --tls-cert-file, the server gets its own certificate for this name")
	flags.String("tls-cert-file", "", "PEM file with the server certificate, for example from cert-manager")
	flags.String("tls-key-file", "", "PEM file with the private key of the server certificate")
	flags.String("identity-ca-cert-file", "",
		"PEM file with the identity CA certificate. Without it, the server makes a CA and keeps it in the database")
	flags.String("identity-ca-key-file", "", "PEM file with the private key of the identity CA")
	flags.Duration("identity-lifetime", defaultIdentityLifetime,
		"Lifetime of a machine identity certificate, from 1h to 8760h. The client renews it at 2/3 of the lifetime")
	flags.DurationP("expiry", "x", defaultExpiryCheck, "Interval between two checks for certificates to renew")

	// The configuration file can also set each flag, under the "server" key.
	bindPrefixedFlags(serveCmd, "server",
		"port", "agree", "directory", "dns-provider", "domains", "email", "expiry",
		"database-url", "encryption-key-file", "hostname", "tls-cert-file", "tls-key-file",
		"identity-ca-cert-file", "identity-ca-key-file", "identity-lifetime")
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start a server",
	Long:  `Start the server. The server gets certificates from the ACME CA and delivers them to clients.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		c := config.ServerConfig{
			Port:              viper.GetInt("server.port"),
			Agree:             viper.GetBool("server.agree"),
			Directory:         viper.GetString("server.directory"),
			DNSProvider:       viper.GetString("server.dns-provider"),
			Domains:           viper.GetStringSlice("server.domains"),
			Email:             viper.GetString("server.email"),
			DatabaseURL:       viper.GetString("server.database-url"),
			EncryptionKeyFile: viper.GetString("server.encryption-key-file"),
			ExpiryCheckAt:     viper.GetDuration("server.expiry"),

			Hostname:           viper.GetString("server.hostname"),
			TLSCertFile:        viper.GetString("server.tls-cert-file"),
			TLSKeyFile:         viper.GetString("server.tls-key-file"),
			IdentityCACertFile: viper.GetString("server.identity-ca-cert-file"),
			IdentityCAKeyFile:  viper.GetString("server.identity-ca-key-file"),
			IdentityLifetime:   viper.GetDuration("server.identity-lifetime"),
		}
		keys, err := enrollmentKeys()
		if err != nil {
			return err
		}
		c.EnrollmentKeys = keys
		if err = validateServerConfig(&c); err != nil {
			return err
		}
		return server.Run(ctx, &c, UserAgent(), logger)
	},
}

// validateServerConfig returns an error that tells the first missing or inconsistent setting.
// Each flag is also a key under "server" in the configuration file.
func validateServerConfig(c *config.ServerConfig) error {
	switch {
	case c.DatabaseURL == "" || c.EncryptionKeyFile == "":
		return errors.New("set --database-url and --encryption-key-file")
	case !c.Agree:
		return errors.New("accept the ACME Terms of Service with --agree")
	case (c.TLSCertFile == "") != (c.TLSKeyFile == ""):
		return errors.New("set both --tls-cert-file and --tls-key-file, or neither")
	case (c.IdentityCACertFile == "") != (c.IdentityCAKeyFile == ""):
		return errors.New("set both --identity-ca-cert-file and --identity-ca-key-file, or neither")
	case c.TLSCertFile == "" && c.Hostname == "":
		return errors.New("set --hostname, or --tls-cert-file and --tls-key-file")
	case c.IdentityLifetime < minIdentityLifetime || c.IdentityLifetime > maxIdentityLifetime:
		return fmt.Errorf("--identity-lifetime is %s, it must be from %s to %s",
			c.IdentityLifetime, minIdentityLifetime, maxIdentityLifetime)
	default:
		return nil
	}
}

// rawEnrollmentKey is one entry of server.policy.keys in the configuration file.
type rawEnrollmentKey struct {
	Name    string `mapstructure:"name"`
	SHA256  string `mapstructure:"sha256"`
	Expires any    `mapstructure:"expires"` // A YAML date, or a string in the form 2006-01-02.
}

// enrollmentKeys reads server.policy.keys from the configuration file.
func enrollmentKeys() ([]config.EnrollmentKey, error) {
	var raw []rawEnrollmentKey
	if err := viper.UnmarshalKey("server.policy.keys", &raw); err != nil {
		return nil, fmt.Errorf("read server.policy.keys: %w", err)
	}
	keys := make([]config.EnrollmentKey, 0, len(raw))
	for i, r := range raw {
		if r.Name == "" {
			return nil, fmt.Errorf("server.policy.keys[%d] has no name", i)
		}
		if _, err := hex.DecodeString(r.SHA256); err != nil || len(r.SHA256) != sha256.Size*2 {
			return nil, fmt.Errorf("the sha256 of enrollment key %q must be 64 hex characters", r.Name)
		}
		key := config.EnrollmentKey{Name: r.Name, SHA256: strings.ToLower(r.SHA256)}
		switch expires := r.Expires.(type) {
		case nil:
		case time.Time:
			key.Expires = expires
		case string:
			t, err := time.Parse(time.DateOnly, expires)
			if err != nil {
				return nil, fmt.Errorf("the expiry date of enrollment key %q: %w", r.Name, err)
			}
			key.Expires = t
		default:
			return nil, fmt.Errorf("the expiry date of enrollment key %q must have the form 2006-01-02", r.Name)
		}
		keys = append(keys, key)
	}
	return keys, nil
}
