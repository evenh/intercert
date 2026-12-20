package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ServerConfig is the configuration of a server.
type ServerConfig struct {
	Port int // TCP port for the gRPC API.
	// HTTPAddr is the address of the HTTP listener for the web UI, /healthz and /readyz.
	HTTPAddr string
	// MetricsAddr is the address of the /metrics listener. If it is empty, the listener is off.
	MetricsAddr string
	// ShutdownDelay is the time between the start of the shutdown and GracefulStop. In this time
	// /readyz gives 503, so load balancers stop sending new connections.
	ShutdownDelay time.Duration
	// TrustedProxies are the addresses that can send a PROXY header. If it is empty, no
	// address can send one.
	TrustedProxies []netip.Prefix
	// HistoryRetention is how long the database keeps the history: the audit of the
	// administrators, the ACME events and the orders of the machines.
	HistoryRetention time.Duration
	// Agree is true when the operator accepts the Terms of Service of the ACME CA.
	Agree     bool
	Directory string // URL of the ACME directory.
	// EABKeyID and EABMACKeyFile are the External Account Binding of a commercial ACME CA, for
	// example DigiCert. The file holds the base64url-encoded MAC key. Both are empty for Let's
	// Encrypt.
	EABKeyID      string
	EABMACKeyFile string
	DNSProvider   string // Name of the DNS provider that solves DNS-01 challenges.
	// Domains is the domain allowlist, for example "example.com". Names under a domain are also allowed.
	// An empty list allows all names.
	Domains []string
	Email   string // Contact email for the ACME account.
	// DatabaseURL is the Postgres connection URL. The database keeps all server state.
	DatabaseURL string
	// DatabaseMaxConns limits the connections of one replica to the database.
	DatabaseMaxConns int
	// EncryptionKeyFile holds the base64-encoded 32-byte key that encrypts the stored values.
	EncryptionKeyFile string
	// PreviousEncryptionKeyFile holds the key before a key rotation. The server can read the values
	// that this key encrypts, but it encrypts new values with the key of EncryptionKeyFile only.
	PreviousEncryptionKeyFile string
	// ExpiryCheckAt is the interval between two checks for certificates to renew.
	ExpiryCheckAt time.Duration
	// Hostname is the DNS name of the server. If TLSCertFile is empty, the server gets its own
	// certificate for this name from the ACME CA.
	Hostname string
	// TLSCertFile and TLSKeyFile hold the server certificate, for example from cert-manager.
	TLSCertFile string
	TLSKeyFile  string
	// IdentityCACertFile and IdentityCAKeyFile hold the identity CA. If they are empty, the server
	// makes a CA and keeps it in the database.
	IdentityCACertFile string
	IdentityCAKeyFile  string
	// DNSPropagationDelay is the time that the server waits after it writes a DNS-01 record and
	// before it starts the propagation check. Zero means no wait.
	DNSPropagationDelay time.Duration
	// DNSResolver is the address (host:port) of the DNS server for CertMagic: the ACME client,
	// the DNS-01 zone lookup and the propagation check. Empty means the system resolver, and
	// CertMagic queries the authoritative nameservers for the propagation check.
	DNSResolver string
	// IdentityLifetime is the lifetime of an identity certificate. The client renews it at 2/3.
	IdentityLifetime time.Duration
	// SlackWebhookURLFile holds the URL of a Slack incoming webhook. The URL is a secret. If the
	// path is empty, the server sends no messages.
	SlackWebhookURLFile string
	// OIDC configures the admin API and the web UI. If Issuer is empty, both are off.
	OIDC OIDC
}

// OIDC is the configuration of the OpenID Connect provider for administrators.
type OIDC struct {
	Issuer   string `mapstructure:"issuer"`    // For example https://login.microsoftonline.com/<tenant>/v2.0.
	ClientID string `mapstructure:"client-id"` // The application of intercert.
	// Audience is the "aud" of the access tokens. The default is ClientID.
	Audience string `mapstructure:"audience"`
	// Scope must be in the "scp" or "scope" claim of each access token. An ID token has no
	// scope, so the admin API refuses it. The default is "admin".
	Scope string `mapstructure:"scope"`
	// ClientSecretFile holds the secret for the login of the web UI. If it is empty, the UI uses
	// PKCE only, as a public client.
	ClientSecretFile string `mapstructure:"client-secret-file"`
	// PublicURL is the URL of the web UI, for example https://intercert.example.com. The UI is
	// off if it is empty.
	PublicURL string `mapstructure:"public-url"`
	// RoleClaim is the claim with the roles. The default is "roles".
	RoleClaim   string   `mapstructure:"role-claim"`
	AdminRoles  []string `mapstructure:"admin-roles"`  // Roles that can decide.
	ViewerRoles []string `mapstructure:"viewer-roles"` // Roles that can read.
}

// Action is the decision of a policy rule.
type Action string

// The actions of the policy. Manual means that an administrator must decide.
const (
	ActionAllow  Action = "allow"
	ActionManual Action = "manual"
	ActionDeny   Action = "deny"
)

// Policy is the policy of the server: enrollment keys, rules and defaults. The database holds it.
type Policy struct {
	Keys []EnrollmentKey
	// Rules are evaluated in order. The first rule that matches decides.
	Rules []Rule
	// DefaultWithKey and DefaultWithoutKey decide when no rule matches.
	DefaultWithKey    Action
	DefaultWithoutKey Action
}

// Rule is a policy rule. Each field is optional. A rule matches if each field that is set
// matches. A field matches if one of its values matches.
type Rule struct {
	Names     []string // Patterns on the DNS name, label by label. "**" first matches 1 or more labels.
	Hostnames []string // Globs (path.Match) on the host name that the machine claims.
	CIDRs     []netip.Prefix
	Keys      []string // Names of enrollment keys.
	Action    Action
}

// EnrollmentKey is a named, reusable enrollment key. The database holds only its hash.
type EnrollmentKey struct {
	Name    string
	SHA256  string    // Hex SHA-256 of the key.
	Expires time.Time // The zero time means that the key does not expire.
}

// ClientConfig is the configuration of a client.
type ClientConfig struct {
	// Server is the host:port address of the server. The port is required. The host is also the
	// TLS server name.
	Server  string
	Storage string // Directory for the data that the client keeps.
	// EnrollmentKeyFile holds the enrollment key. The client reads it only to enroll.
	EnrollmentKeyFile string
	// ServerCAFile holds the CA certificates that the client trusts for the server certificate.
	// If it is empty, the client uses the system roots.
	ServerCAFile string
	// MetricsAddr is the address of the /metrics listener. If it is empty, the listener is off.
	MetricsAddr string
	// RetryPeriod is how long the client tries again after a failed certificate request. Then
	// only the reconcile asks again.
	RetryPeriod time.Duration
	// Certificates gives the DNS names of the client, each with its outputs and hooks.
	Certificates []Certificate
}

// Certificate gives where the client writes the certificate for a DNS name, and what it runs
// after a change.
type Certificate struct {
	Name    string           `mapstructure:"name"`
	Outputs []map[string]any `mapstructure:"outputs"` // Each has a "type" field.
	Hooks   []Hook           `mapstructure:"hooks"`
	// Check is the host:port address that the client connects to after each delivery, for
	// example 127.0.0.1:443. The client reports the certificate that the address shows. If it
	// is empty, the client does no check.
	Check string `mapstructure:"check"`
}

// Hook is a command that the client runs after a certificate changes. The client runs it
// without a shell.
type Hook struct {
	Command []string      `mapstructure:"command"`
	Timeout time.Duration `mapstructure:"timeout"` // The default is one minute.
}

const serverExample = "intercert.example.com:6300"

// ValidateServer makes sure that Server has a host and a port from 1 to 65535.
func (c *ClientConfig) ValidateServer() error {
	if c.Server == "" {
		return errors.New("client.server is empty: set it to host:port, for example " + serverExample)
	}
	host, port, err := net.SplitHostPort(c.Server)
	n, convErr := strconv.Atoi(port)
	if err != nil || host == "" || convErr != nil || n < 1 || n > 65535 {
		return fmt.Errorf("client.server %q must have the form host:port, for example %s", c.Server, serverExample)
	}
	return nil
}

// DialTarget returns the gRPC target of the server. The passthrough scheme gives the host name
// to the dialer of Go and not to the DNS resolver of gRPC. The dialer tries IPv6 and IPv4 at
// the same time, so an address that does not answer does not stop the connection.
func (c *ClientConfig) DialTarget() string {
	return "passthrough:///" + c.Server
}

// IdentityDir returns the directory with the identity of the machine: key.pem and cert.pem.
func (c *ClientConfig) IdentityDir() string {
	return filepath.Join(c.Storage, "identity")
}

// Names returns the DNS names of Certificates, in lowercase, sorted and without duplicates.
func (c *ClientConfig) Names() []string {
	names := make([]string, 0, len(c.Certificates))
	for _, cc := range c.Certificates {
		names = append(names, strings.ToLower(cc.Name))
	}
	slices.Sort(names)
	return slices.Compact(names)
}
