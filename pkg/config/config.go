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
	Storage string // Directory for certificates, keys and ACME account data.
	// ExpiryCheckAt is the interval between two checks for certificates to renew.
	ExpiryCheckAt time.Duration
}

// ClientConfig is the configuration of a client.
type ClientConfig struct {
	Hostname string   // Host name of the server.
	Port     int      // gRPC port of the server.
	Storage  string   // Directory for the data that the client keeps.
	Domains  []string // DNS names to get certificates for.
}

// DialAddr returns the host:port address of the server.
func (c *ClientConfig) DialAddr() string {
	return net.JoinHostPort(c.Hostname, strconv.Itoa(c.Port))
}

// CertDir returns the directory where the client writes certificates.
func (c *ClientConfig) CertDir() string {
	return c.Storage + "/certs"
}
