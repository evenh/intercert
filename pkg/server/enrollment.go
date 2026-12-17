package server

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

const (
	// maxHostnameLength is the longest DNS name.
	maxHostnameLength = 253
	// maxLabelLength is the longest label of a DNS name.
	maxLabelLength = 63
	// maxEnrollNames is the largest number of DNS names in one enrollment.
	maxEnrollNames = 100
	// maxPendingMachines is the largest number of machines that wait for an administrator.
	// Enroll is public, so without a limit a caller can fill the database and the queue.
	// ponytail: one limit for all sources. If one source must not block the others, add a
	// limit for each source address.
	maxPendingMachines = 1000
)

// EnrollmentService gives machines their identity certificates.
type EnrollmentService struct {
	api.UnimplementedEnrollmentServiceServer

	db       *sql.DB
	ca       *identity.CA
	policy   *policy
	lifetime time.Duration // of an identity certificate
	logger   *slog.Logger

	maxPending int // The largest number of pending machines.
}

// NewEnrollmentService returns an EnrollmentService. The policy decides if a new machine is
// approved at once, pending until an administrator decides, or refused. Identity certificates
// are valid for lifetime.
func NewEnrollmentService(db *sql.DB, ca *identity.CA, p *policy, lifetime time.Duration, logger *slog.Logger) *EnrollmentService {
	return &EnrollmentService{
		db: db, ca: ca, policy: p, lifetime: lifetime, logger: logger, maxPending: maxPendingMachines,
	}
}

// validateEnrollRequest returns an InvalidArgument error if the hostname or a DNS name of req is
// not valid.
func validateEnrollRequest(req *api.EnrollRequest) error {
	hostname := req.GetHostname()
	if hostname == "" || len(hostname) > maxHostnameLength ||
		strings.ContainsFunc(hostname, func(r rune) bool { return r != '.' && notLabelRune(r) }) {
		return status.Error(codes.InvalidArgument, "the hostname must have 1 to 253 letters, digits, '.', '-' or '_'")
	}
	if len(req.GetDnsNames()) > maxEnrollNames {
		return status.Errorf(codes.InvalidArgument, "an enrollment can have at most %d DNS names", maxEnrollNames)
	}
	for _, name := range req.GetDnsNames() {
		if !validDNSName(name) {
			return status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name. Only the first label can be \"*\"", name)
		}
	}
	return nil
}

// Enroll adds the machine of the CSR, or returns its current enrollment. It is idempotent.
func (s *EnrollmentService) Enroll(ctx context.Context, req *api.EnrollRequest) (*api.EnrollResponse, error) {
	csr, err := x509.ParseCertificateRequest(req.GetCsr())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the CSR is not valid")
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "the signature of the CSR is not valid")
	}
	if err = validateEnrollRequest(req); err != nil {
		return nil, err
	}
	hostname := req.GetHostname()
	id, err := identity.MachineID(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the public key of the CSR is not supported")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the public key of the CSR is not supported")
	}

	ip := peerIP(ctx)
	keyName, state, err := s.decideEnrollment(ctx, id, hostname, ip)
	if err != nil {
		return nil, err
	}
	if state == store.MachinePending {
		if err = s.roomForPending(ctx, id); err != nil {
			return nil, err
		}
	}
	m, err := store.EnrollMachine(ctx, s.db, store.Machine{
		ID: id, Hostname: hostname, State: state, PublicKey: publicKey, LastIP: ip, EnrollmentKey: keyName,
	})
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot store the machine", "machine_id", id, "error", err)
		return nil, status.Error(codes.Unavailable, "cannot store the machine")
	}
	if m.Hostname != hostname {
		s.logger.WarnContext(ctx, "the machine sent another hostname, the server keeps the first",
			"machine_id", id, "hostname", m.Hostname, "sent_hostname", hostname, "ip", ip)
	}
	// Record the names that wait for an administrator, so that the administrator can decide
	// them together with the machine.
	for _, name := range req.GetDnsNames() {
		_, err = s.policy.authorize(ctx, m, name, ip)
		if errors.Is(err, store.ErrTooManyPending) {
			s.logger.WarnContext(ctx, "the machine has too many pending names", "machine_id", id)
			break
		}
		if err != nil {
			s.logger.ErrorContext(ctx, "cannot authorize the DNS name", "machine_id", id, "dns_name", name, "error", err)
			return nil, status.Error(codes.Unavailable, "cannot authorize the DNS names")
		}
	}
	s.logger.InfoContext(ctx, "enrollment", "machine_id", id, "hostname", m.Hostname, "ip", m.LastIP, "state", m.State, "enrollment_key", keyName)
	e, err := s.enrollment(m)
	if err != nil {
		return nil, err
	}
	return &api.EnrollResponse{Enrollment: e}, nil
}

// decideEnrollment returns the name of the enrollment key of the call and the state that the
// policy gives to the new machine. A key that is not valid or a policy that refuses the machine
// gives an error.
func (s *EnrollmentService) decideEnrollment(ctx context.Context, id, hostname, ip string) (string, store.MachineState, error) {
	policy, err := s.policy.current(ctx)
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot load the policy", "error", err)
		return "", "", status.Error(codes.Unavailable, "cannot load the policy")
	}
	keyName, err := policy.enrollmentKey(ctx, time.Now())
	if err != nil {
		s.logger.WarnContext(ctx, "refused an enrollment key", "machine_id", id, "hostname", hostname, "ip", ip, "error", err)
		// The caller has no identity yet, so it gets the same error for each refused key.
		return "", "", status.Error(codes.Unauthenticated, "the enrollment key is not valid")
	}
	addr, _ := netip.ParseAddr(ip)
	switch policy.decide(subject{hostname: hostname, ip: addr, key: keyName}) {
	case config.ActionAllow:
		return keyName, store.MachineApproved, nil
	case config.ActionDeny:
		s.logger.WarnContext(ctx, "the policy refused an enrollment", "machine_id", id, "hostname", hostname, "ip", ip, "enrollment_key", keyName)
		return "", "", status.Error(codes.PermissionDenied, "the policy refuses this machine")
	case config.ActionManual:
	}
	return keyName, store.MachinePending, nil
}

// GetEnrollment returns the enrollment of a machine. A client calls it until an administrator
// approves the machine. The identity certificate is public data, and only the holder of the
// private key can use it.
func (s *EnrollmentService) GetEnrollment(ctx context.Context, req *api.GetEnrollmentRequest) (*api.GetEnrollmentResponse, error) {
	m, err := store.LookupMachine(ctx, s.db, req.GetMachineId())
	if errors.Is(err, store.ErrMachineNotFound) {
		return nil, status.Error(codes.NotFound, "the machine is not enrolled")
	}
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot look up the machine", "machine_id", req.GetMachineId(), "error", err)
		return nil, status.Error(codes.Unavailable, "cannot look up the machine")
	}
	e, err := s.enrollment(m)
	if err != nil {
		return nil, err
	}
	return &api.GetEnrollmentResponse{Enrollment: e}, nil
}

// RenewIdentity returns a new identity certificate for the authenticated machine and its key.
// ponytail: the key of a machine does not change. To use a new key, the machine enrolls again.
func (s *EnrollmentService) RenewIdentity(ctx context.Context, _ *api.RenewIdentityRequest) (*api.RenewIdentityResponse, error) {
	m, ok := machineFrom(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "the call has no machine")
	}
	der, err := s.sign(m)
	if err != nil {
		return nil, err
	}
	s.logger.InfoContext(ctx, "renewed the identity", "machine_id", m.ID)
	return &api.RenewIdentityResponse{IdentityCertificate: der}, nil
}

// enrollment returns the enrollment of m, with an identity certificate if m is approved.
func (s *EnrollmentService) enrollment(m store.Machine) (*api.Enrollment, error) {
	res := &api.Enrollment{MachineId: m.ID, State: enrollmentState(m.State)}
	if m.State == store.MachineApproved {
		der, err := s.sign(m)
		if err != nil {
			return nil, err
		}
		res.IdentityCertificate = der
	}
	return res, nil
}

func (s *EnrollmentService) sign(m store.Machine) ([]byte, error) {
	pub, err := x509.ParsePKIXPublicKey(m.PublicKey)
	if err != nil {
		return nil, status.Error(codes.Internal, "the stored public key is not valid")
	}
	der, err := s.ca.Sign(pub, m.Hostname, s.lifetime)
	if err != nil {
		s.logger.Error("cannot sign the identity certificate", "machine_id", m.ID, "error", err)
		return nil, status.Error(codes.Internal, "cannot sign the identity certificate")
	}
	return der, nil
}

// roomForPending returns an error if the machine id is new and the number of pending machines
// is at the limit.
func (s *EnrollmentService) roomForPending(ctx context.Context, id string) error {
	_, err := store.LookupMachine(ctx, s.db, id)
	if err == nil {
		return nil
	}
	if !errors.Is(err, store.ErrMachineNotFound) {
		s.logger.ErrorContext(ctx, "cannot look up the machine", "machine_id", id, "error", err)
		return status.Error(codes.Unavailable, "cannot store the machine")
	}
	n, err := store.CountMachines(ctx, s.db, store.MachinePending)
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot count the pending machines", "error", err)
		return status.Error(codes.Unavailable, "cannot store the machine")
	}
	if n >= s.maxPending {
		s.logger.WarnContext(ctx, "refused an enrollment, too many machines are pending", "machine_id", id, "ip", peerIP(ctx), "pending", n)
		return status.Error(codes.ResourceExhausted, "too many machines wait for an administrator")
	}
	return nil
}

// enrollmentKey returns the name of the enrollment key in the metadata of ctx, or "" if the
// call has no key. A key that does not match or that expired gives an error.
func (p *policy) enrollmentKey(ctx context.Context, now time.Time) (string, error) {
	if len(metadata.ValueFromIncomingContext(ctx, "authorization")) == 0 {
		return "", nil
	}
	key, err := bearerToken(ctx)
	if err != nil {
		return "", err
	}
	hash := identity.HashEnrollmentKey(key)
	for _, k := range p.Keys {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(k.SHA256)) != 1 {
			continue
		}
		if !k.Expires.IsZero() && now.After(k.Expires) {
			return "", errors.New("the enrollment key expired")
		}
		return k.Name, nil
	}
	return "", errors.New("the enrollment key is not known")
}

// validDNSName reports whether name is a DNS name that the server can get a certificate for: at
// least two labels of 1 to 63 letters, digits, hyphens or underscores. Only the first label of
// a wildcard name is "*", as ACME requires. A wildcard covers one label only.
func validDNSName(name string) bool {
	labels := strings.Split(name, ".")
	if len(name) > maxHostnameLength || len(labels) < 2 {
		return false
	}
	for i, label := range labels {
		if label == "*" && i == 0 {
			continue
		}
		if label == "" || len(label) > maxLabelLength || strings.ContainsFunc(label, notLabelRune) {
			return false
		}
	}
	return true
}

// notLabelRune reports whether r cannot be in a DNS label.
func notLabelRune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

func enrollmentState(s store.MachineState) api.EnrollmentState {
	switch s {
	case store.MachinePending:
		return api.EnrollmentState_ENROLLMENT_STATE_PENDING
	case store.MachineApproved:
		return api.EnrollmentState_ENROLLMENT_STATE_APPROVED
	case store.MachineDenied:
		return api.EnrollmentState_ENROLLMENT_STATE_DENIED
	case store.MachineRevoked:
		return api.EnrollmentState_ENROLLMENT_STATE_REVOKED
	default:
		return api.EnrollmentState_ENROLLMENT_STATE_UNSPECIFIED
	}
}
