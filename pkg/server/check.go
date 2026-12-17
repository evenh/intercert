package server

import (
	"context"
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
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/tlscheck"
)

const (
	// machineCheckTimeout is the time that a machine has to answer a check request. It is
	// longer than the check of the machine itself.
	machineCheckTimeout = tlscheck.Timeout + 5*time.Second
	defaultPort         = 443
	maxPort             = 65535
)

// storedCertificate returns the leaf certificate that CertMagic has in storage for dnsName. The
// name must be exact: the wildcard of a parent name does not match. If storage has no
// certificate, the error is [fs.ErrNotExist].
func (s *IssuerService) storedCertificate(ctx context.Context, dnsName string) (*x509.Certificate, error) {
	data, err := s.magic.Storage.Load(ctx, certmagic.StorageKeys.SiteCert(s.magic.Issuers[0].IssuerKey(), dnsName))
	if err != nil {
		return nil, fmt.Errorf("load the certificate of %s: %w", dnsName, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("the certificate of %s is not PEM", dnsName)
	}
	return x509.ParseCertificate(block.Bytes)
}

// CheckCertificate compares the certificate that a host shows with the certificate that
// intercert has now. Without a machine ID, the server connects to the host. The host must be a
// name that has its own certificate in storage, so the server connects only to hosts that it
// gave a certificate. With a machine ID, the machine checks the address in its configuration.
func (s *AdminService) CheckCertificate(ctx context.Context, req *api.CheckCertificateRequest) (*api.CheckCertificateResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(req.GetDnsName()))
	onMachine := req.GetMachineId() != ""
	// A machine can have a wildcard certificate. The server cannot connect to a wildcard.
	if !validDNSName(name) || (!onMachine && strings.HasPrefix(name, "*")) {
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
	if onMachine {
		return s.checkOnMachine(ctx, req.GetMachineId(), name, tlscheck.Info(stored))
	}
	res := &api.CheckCertificateResponse{
		Address:  net.JoinHostPort(name, strconv.FormatUint(uint64(port), 10)),
		Expected: tlscheck.Info(stored),
	}
	// A failed connection is a result of the check, not an error of the call. A failed dial
	// shows a general message, so the result does not tell the internal address or the state of
	// the port. The log has the full error.
	remote, leaf, dialErr := tlscheck.Presented(ctx, res.GetAddress(), name)
	var opErr *net.OpError
	switch {
	case errors.As(dialErr, &opErr) && opErr.Op == "dial":
		s.logger.InfoContext(ctx, "the check cannot connect", "dns_name", name, "error", dialErr)
		res.Error = "cannot connect to " + res.GetAddress() + ". If outbound rules block the server, check on the machine"
	case dialErr != nil:
		res.Error = dialErr.Error()
	default:
		res.Address = remote
		res.Presented = tlscheck.Info(leaf)
		res.Match = res.GetPresented().GetSha256() == res.GetExpected().GetSha256()
	}
	return res, nil
}

// checkOnMachine asks the machine to check name through its renewal stream, and waits for the
// answer.
func (s *AdminService) checkOnMachine(
	ctx context.Context,
	machineID, name string,
	current *api.CertificateInfo,
) (*api.CheckCertificateResponse, error) {
	m, err := store.LookupMachine(ctx, s.db, machineID)
	if errors.Is(err, store.ErrMachineNotFound) {
		return nil, status.Errorf(codes.NotFound, "no machine %s", machineID)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	if m.State != store.MachineApproved {
		return nil, status.Errorf(codes.FailedPrecondition, "machine %s is %s, not approved", m.Hostname, m.State)
	}
	if s.checks == nil {
		return nil, status.Error(codes.Unimplemented, "the server cannot send check requests")
	}
	done, stop, err := s.checks.request(ctx, machineID, name)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	defer stop()
	wait, cancel := context.WithTimeout(ctx, machineCheckTimeout)
	defer cancel()
	select {
	case <-done:
	case <-wait.Done():
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		return nil, status.Errorf(codes.Unavailable,
			"%s did not answer in %s. Make sure that the client runs and is connected", m.Hostname,
			machineCheckTimeout)
	}
	statuses, err := store.ListStatus(ctx, s.db, machineID)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	for _, st := range statuses {
		if st.DNSName != name {
			continue
		}
		res := &api.CheckCertificateResponse{
			Address: st.CheckAddress, Expected: current, Presented: unmarshalInfo(st.Served), Error: st.CheckError,
		}
		if res.GetAddress() == "" && res.GetError() == "" {
			res.Error = "the configuration of the certificate on the machine has no check address"
		}
		res.Match = res.GetPresented() != nil && res.GetPresented().GetSha256() == current.GetSha256()
		return res, nil
	}
	return nil, status.Errorf(codes.Unavailable, "%s answered without a status for %s", m.Hostname, name)
}
