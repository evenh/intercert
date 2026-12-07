// Package tlscheck gets the certificate that a TLS host shows, for the certificate check of the
// server and of the client.
package tlscheck

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	// Timeout is the longest time of a check.
	Timeout = 10 * time.Second
	hexBase = 16
)

// Presented returns the remote address and the leaf certificate that the host at address shows
// for serverName. If serverName is empty, the client sends no server name. Presented does not
// verify the certificate, because the caller compares it with the certificate of intercert. The
// connection is not the mTLS of intercert, so it does not use identity.TLSConfig.
func Presented(ctx context.Context, address, serverName string) (string, *x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		//nolint:gosec // The check reads the certificate only and compares its fingerprint.
		InsecureSkipVerify: true,
	}}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", nil, fmt.Errorf("connect to %s: %w", address, err)
	}
	defer conn.Close()
	tlsConn, _ := conn.(*tls.Conn) // tls.Dialer always returns a *tls.Conn.
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", nil, fmt.Errorf("%s did not show a certificate", address)
	}
	return conn.RemoteAddr().String(), certs[0], nil
}

// Info returns the fields of c that an administrator compares.
func Info(c *x509.Certificate) *api.CertificateInfo {
	sum := sha256.Sum256(c.Raw)
	hex := make([]string, len(sum))
	for i, b := range sum {
		hex[i] = fmt.Sprintf("%02X", b)
	}
	return &api.CertificateInfo{
		Serial:    strings.ToUpper(c.SerialNumber.Text(hexBase)),
		Sha256:    strings.Join(hex, ":"),
		NotBefore: c.NotBefore.Unix(),
		NotAfter:  c.NotAfter.Unix(),
		DnsNames:  c.DNSNames,
		Issuer:    c.Issuer.CommonName,
	}
}

// ServerName returns the server name to send for the certificate name. A wildcard is not a
// host name, so the client sends none for it.
func ServerName(name string) string {
	if strings.HasPrefix(name, "*") {
		return ""
	}
	return name
}
