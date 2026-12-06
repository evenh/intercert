package config

import (
	"net"
	"strconv"
	"time"
)

// ServerConfig is the configuration of a server.
type ServerConfig struct {
	Port int // TCP port for the gRPC API.
	// Agree is true when the operator accepts the Terms of Service of the ACME CA.
	Agree       bool
	Directory   string // URL of the ACME directory.
	DNSProvider string // Name of the DNS provider that solves DNS-01 challenges.
	// Domains is the domain allowlist: base domains such as "example.com".
	// An empty list allows all names.
	Domains []string
	Email   string // Contact email for the ACME account.
	// DatabaseURL is the Postgres connection URL. The database keeps all server state.
	DatabaseURL string
	// EncryptionKeyFile holds the base64-encoded 32-byte key that encrypts the stored values.
	EncryptionKeyFile string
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
	// EnrollmentKeys are the enrollment keys that approve a new machine at once.
	EnrollmentKeys []EnrollmentKey
	// IdentityLifetime is the lifetime of an identity certificate. The client renews it at 2/3.
	IdentityLifetime time.Duration
}

// EnrollmentKey is a named, reusable enrollment key. The configuration holds only its hash.
type EnrollmentKey struct {
	Name    string
	SHA256  string    // Hex SHA-256 of the key, from "intercert keygen".
	Expires time.Time // The zero time means that the key does not expire.
}

// ClientConfig is the configuration of a client.
type ClientConfig struct {
	Hostname string   // Host name of the server.
	Port     int      // gRPC port of the server.
	Storage  string   // Directory for the data that the client keeps.
	Domains  []string // DNS names to get certificates for.
	// EnrollmentKeyFile holds the enrollment key. The client reads it only to enroll.
	EnrollmentKeyFile string
	// ServerCAFile holds the CA certificates that the client trusts for the server certificate.
	// If it is empty, the client uses the system roots.
	ServerCAFile string
}

// DialAddr returns the host:port address of the server.
func (c *ClientConfig) DialAddr() string {
	return net.JoinHostPort(c.Hostname, strconv.Itoa(c.Port))
}

// IdentityDir returns the directory with the identity of the machine: key.pem and cert.pem.
func (c *ClientConfig) IdentityDir() string {
	return c.Storage + "/identity"
}

// CertDir returns the directory where the client writes certificates.
func (c *ClientConfig) CertDir() string {
	return c.Storage + "/certs"
}
