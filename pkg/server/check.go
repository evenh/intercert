package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	checkTimeout = 10 * time.Second
	defaultPort  = 443
	maxPort      = 65535
	hexBase      = 16
)

// storedCertificate returns the leaf certificate that CertMagic has in storage for dnsName, or
// for the wildcard of dnsName. If storage has neither, the error is [fs.ErrNotExist].
func (s *IssuerService) storedCertificate(ctx context.Context, dnsName string) (*x509.Certificate, error) {
	key := s.magic.Issuers[0].IssuerKey()
	names := []string{dnsName}
	if _, parent, ok := strings.Cut(dnsName, "."); ok {
		names = append(names, "*."+parent)
	}
	for _, name := range names {
		data, err := s.magic.Storage.Load(ctx, certmagic.StorageKeys.SiteCert(key, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("load the certificate of %s: %w", name, err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("the certificate of %s is not PEM", name)
		}
		return x509.ParseCertificate(block.Bytes)
	}
	return nil, fs.ErrNotExist
}

// CheckCertificate connects to a host with TLS and compares the certificate that the host shows
// with the certificate that intercert has now. The host must be a name that intercert has a
// certificate for, so the server connects only to hosts that it gave a certificate.
func (s *AdminService) CheckCertificate(
	ctx context.Context,
	req *api.CheckCertificateRequest,
) (*api.CheckCertificateResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(req.GetDnsName()))
	if !validDNSName(name) || strings.HasPrefix(name, "*") {
		return nil, status.Errorf(codes.InvalidArgument, "%q is not a valid host name", req.GetDnsName())
	}
	port := req.GetPort()
	if port == 0 {
		port = defaultPort
	}
	if port > maxPort {
		return nil, status.Errorf(codes.InvalidArgument, "%d is not a valid port", port)
	}
	stored, err := s.certificate(ctx, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, status.Errorf(codes.NotFound, "intercert has no certificate for %s", name)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.CheckCertificateResponse{
		Address:  net.JoinHostPort(name, strconv.FormatUint(uint64(port), 10)),
		Expected: certificateInfo(stored),
	}
	// A failed connection is a result of the check, not an error of the call.
	if p, dialErr := presentedCertificate(ctx, res.GetAddress(), name); dialErr != nil {
		res.Error = dialErr.Error()
	} else {
		res.Address = p.address
		res.Presented = certificateInfo(p.leaf)
		res.Match = res.GetPresented().GetSha256() == res.GetExpected().GetSha256()
	}
	return res, nil
}

type presented struct {
	address string // The IP address and port of the connection.
	leaf    *x509.Certificate
}

// presentedCertificate returns the leaf certificate that the host at address shows for
// serverName. It does not verify the certificate, because the check compares it with the
// certificate of intercert. The connection is not the mTLS of intercert, so it does not use
// identity.TLSConfig.
func presentedCertificate(ctx context.Context, address, serverName string) (presented, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		//nolint:gosec // The check reads the certificate only and compares its fingerprint.
		InsecureSkipVerify: true,
	}}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return presented{}, fmt.Errorf("connect to %s: %w", address, err)
	}
	defer conn.Close()
	tlsConn, _ := conn.(*tls.Conn) // tls.Dialer always returns a *tls.Conn.
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return presented{}, fmt.Errorf("%s did not show a certificate", address)
	}
	return presented{address: conn.RemoteAddr().String(), leaf: certs[0]}, nil
}

// certificateInfo returns the fields of c that an administrator compares.
func certificateInfo(c *x509.Certificate) *api.CertificateInfo {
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
