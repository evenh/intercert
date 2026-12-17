package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"slices"
	"strings"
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
	flags.StringP("dns-provider", "P", "", "DNS provider for DNS-01 challenges (digitalocean)")
	flags.StringSliceP("domains", "d", nil, "Domain allowlist: the domains that the server issues certificates for, and the names under them")
	flags.StringP("email", "e", "", "Contact email for the ACME account")
	flags.String("database-url", "", "Postgres connection URL. The database keeps all server state")
	flags.String("encryption-key-file", "", "File with the base64-encoded 32-byte key that encrypts stored values (openssl rand -base64 32)")
	flags.String("hostname", "", "DNS name of the server. Without --tls-cert-file, the server gets its own certificate for this name")
	flags.String("tls-cert-file", "", "PEM file with the server certificate, for example from cert-manager")
	flags.String("tls-key-file", "", "PEM file with the private key of the server certificate")
	flags.String("identity-ca-cert-file", "",
		"PEM file with the identity CA certificate. Without it, the server makes a CA and keeps it in the database")
	flags.String("identity-ca-key-file", "", "PEM file with the private key of the identity CA")
	flags.Duration("identity-lifetime", defaultIdentityLifetime,
		"Lifetime of a machine identity certificate, from 1h to 8760h. The client renews it at 2/3 of the lifetime")
	flags.DurationP("expiry", "x", defaultExpiryCheck, "Interval between two checks for certificates to renew")
	flags.String("http-addr", ":6301", "Address of the HTTP listener for /healthz, /readyz and /metrics")
	flags.Duration("shutdown-delay", defaultShutdownDelay, "Time between SIGTERM and the stop of the gRPC listener. In this time /readyz gives 503")
	flags.StringSlice("trusted-proxies", nil, "Networks (CIDR) that can send a PROXY v2 header. Without it, the server refuses each header")
	flags.Duration("dns-propagation-delay", 0, "Time to wait after the server writes a DNS-01 record and before it checks propagation")
	flags.String("dns-over-https", "",
		"URL of a DNS over HTTPS resolver. If set, the DNS queries of CertMagic and of the ACME client go to this resolver")

	// The configuration file can also set each flag, under the "server" key.
	bindPrefixedFlags(serveCmd, "server",
		"port", "agree", "directory", "dns-provider", "domains", "email", "expiry",
		"database-url", "encryption-key-file", "hostname", "tls-cert-file", "tls-key-file",
		"identity-ca-cert-file", "identity-ca-key-file", "identity-lifetime", "dns-propagation-delay",
		"dns-over-https", "http-addr", "shutdown-delay", "trusted-proxies")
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
			HTTPAddr:          viper.GetString("server.http-addr"),
			ShutdownDelay:     viper.GetDuration("server.shutdown-delay"),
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

			DNSPropagationDelay: viper.GetDuration("server.dns-propagation-delay"),
		}
		for _, s := range viper.GetStringSlice("server.trusted-proxies") {
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("server.trusted-proxies: %w", err)
			}
			c.TrustedProxies = append(c.TrustedProxies, prefix.Masked())
		}
		policy, err := serverPolicy()
		if err != nil {
			return err
		}
		c.Policy = policy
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
		}
		return server.Run(ctx, &c, UserAgent(), logger)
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

// validateServerConfig returns an error that tells the first missing or inconsistent setting.
// Each flag is also a key under "server" in the configuration file.
func validateServerConfig(c *config.ServerConfig) error {
	switch {
	case c.DatabaseURL == "" || c.EncryptionKeyFile == "":
		return errors.New("set --database-url and --encryption-key-file")
	case !c.Agree:
		return errors.New("accept the ACME Terms of Service with --agree")
	case c.Email == "":
		// CertMagic #420: concurrent requests without an email can make an ACME account with
		// the email "default".
		return errors.New("set --email, the contact email for the ACME account")
	case (c.TLSCertFile == "") != (c.TLSKeyFile == ""):
		return errors.New("set both --tls-cert-file and --tls-key-file, or neither")
	case (c.IdentityCACertFile == "") != (c.IdentityCAKeyFile == ""):
		return errors.New("set both --identity-ca-cert-file and --identity-ca-key-file, or neither")
	case c.TLSCertFile == "" && c.Hostname == "":
		return errors.New("set --hostname, or --tls-cert-file and --tls-key-file")
	case c.IdentityLifetime < minIdentityLifetime || c.IdentityLifetime > maxIdentityLifetime:
		return fmt.Errorf("--identity-lifetime is %s, it must be from %s to %s", c.IdentityLifetime, minIdentityLifetime, maxIdentityLifetime)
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

// rawRule is one entry of server.policy.rules in the configuration file.
type rawRule struct {
	Match struct {
		Names     []string `mapstructure:"names"`
		Hostnames []string `mapstructure:"hostnames"`
		CIDRs     []string `mapstructure:"cidrs"`
		Keys      []string `mapstructure:"keys"`
	} `mapstructure:"match"`
	Action string `mapstructure:"action"`
}

// serverPolicy reads server.policy from the configuration file.
func serverPolicy() (config.Policy, error) {
	keys, err := enrollmentKeys()
	if err != nil {
		return config.Policy{}, err
	}
	p := config.Policy{Keys: keys}
	if p.DefaultWithKey, err = action(viper.GetString("server.policy.default-with-key"), config.ActionManual); err != nil {
		return config.Policy{}, fmt.Errorf("server.policy.default-with-key: %w", err)
	}
	if p.DefaultWithoutKey, err = action(viper.GetString("server.policy.default-without-key"), config.ActionManual); err != nil {
		return config.Policy{}, fmt.Errorf("server.policy.default-without-key: %w", err)
	}
	var raw []rawRule
	if err = viper.UnmarshalKey("server.policy.rules", &raw); err != nil {
		return config.Policy{}, fmt.Errorf("read server.policy.rules: %w", err)
	}
	for i, r := range raw {
		rule, ruleErr := policyRule(r, keys)
		if ruleErr != nil {
			return config.Policy{}, fmt.Errorf("server.policy.rules[%d]: %w", i, ruleErr)
		}
		p.Rules = append(p.Rules, rule)
	}
	return p, nil
}

func policyRule(r rawRule, keys []config.EnrollmentKey) (config.Rule, error) {
	a, err := action(r.Action, "")
	if err != nil {
		return config.Rule{}, err
	}
	rule := config.Rule{Action: a, Keys: r.Match.Keys}
	if rule.Names, err = namePatterns(r.Match.Names); err != nil {
		return config.Rule{}, err
	}
	if rule.Hostnames, err = globs(r.Match.Hostnames); err != nil {
		return config.Rule{}, err
	}
	for _, c := range r.Match.CIDRs {
		prefix, parseErr := netip.ParsePrefix(c)
		if parseErr != nil {
			return config.Rule{}, parseErr
		}
		rule.CIDRs = append(rule.CIDRs, prefix.Masked())
	}
	for _, k := range rule.Keys {
		if !slices.ContainsFunc(keys, func(e config.EnrollmentKey) bool { return e.Name == k }) {
			return config.Rule{}, fmt.Errorf("the enrollment key %q is not in server.policy.keys", k)
		}
	}
	return rule, nil
}

// action returns s as an action, or def if s is empty.
func action(s string, def config.Action) (config.Action, error) {
	switch a := config.Action(strings.ToLower(s)); a {
	case "":
		if def == "" {
			return "", errors.New("the action is missing, use allow, manual or deny")
		}
		return def, nil
	case config.ActionAllow, config.ActionManual, config.ActionDeny:
		return a, nil
	default:
		return "", fmt.Errorf("the action %q is not allow, manual or deny", s)
	}
}

// namePatterns returns the DNS name patterns in lowercase. Each label is a glob for one label.
// Only the first label can be "**", which matches one or more labels.
func namePatterns(patterns []string) ([]string, error) {
	out, err := globs(patterns)
	if err != nil {
		return nil, err
	}
	for _, p := range out {
		for i, label := range strings.Split(p, ".") {
			switch {
			case label == "":
				return nil, fmt.Errorf("the pattern %q has an empty label", p)
			case strings.Contains(label, "**") && (label != "**" || i > 0):
				return nil, fmt.Errorf("the pattern %q can have \"**\" only as its first label", p)
			case strings.Contains(label, "/"):
				return nil, fmt.Errorf("the pattern %q has a \"/\"", p)
			}
		}
	}
	return out, nil
}

// globs returns the patterns in lowercase. It returns an error for a pattern that is not valid.
func globs(patterns []string) ([]string, error) {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = strings.ToLower(p)
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("the pattern %q is not valid: %w", p, err)
		}
		out = append(out, p)
	}
	return out, nil
}
