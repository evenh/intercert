package server

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"errors"
	"log/slog"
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

// maxHostnameLength is the longest DNS name.
const maxHostnameLength = 253

// EnrollmentService gives machines their identity certificates.
type EnrollmentService struct {
	api.UnimplementedEnrollmentServiceServer

	db       *sql.DB
	ca       *identity.CA
	keys     []config.EnrollmentKey
	lifetime time.Duration // of an identity certificate
	logger   *slog.Logger
}

// NewEnrollmentService returns an EnrollmentService. A machine that presents one of keys is
// approved at once. Other machines stay pending until an administrator approves them. Identity
// certificates are valid for lifetime.
func NewEnrollmentService(
	db *sql.DB,
	ca *identity.CA,
	keys []config.EnrollmentKey,
	lifetime time.Duration,
	logger *slog.Logger,
) *EnrollmentService {
	return &EnrollmentService{db: db, ca: ca, keys: keys, lifetime: lifetime, logger: logger}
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
	hostname := req.GetHostname()
	if hostname == "" || len(hostname) > maxHostnameLength {
		return nil, status.Error(codes.InvalidArgument, "the hostname must have 1 to 253 characters")
	}
	id, err := identity.MachineID(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the public key of the CSR is not supported")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the public key of the CSR is not supported")
	}

	keyName, err := s.enrollmentKey(ctx, time.Now())
	if err != nil {
		s.logger.WarnContext(ctx, "refused an enrollment key",
			"machine_id", id, "hostname", hostname, "ip", peerIP(ctx), "error", err)
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	state := store.MachinePending
	if keyName != "" {
		state = store.MachineApproved
	}
	m, err := store.EnrollMachine(ctx, s.db, store.Machine{
		ID: id, Hostname: hostname, State: state, PublicKey: publicKey, LastIP: peerIP(ctx),
	})
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot store the machine", "machine_id", id, "error", err)
		return nil, status.Error(codes.Unavailable, "cannot store the machine")
	}
	s.logger.InfoContext(ctx, "enrollment", "machine_id", id, "hostname", m.Hostname,
		"ip", m.LastIP, "state", m.State, "enrollment_key", keyName)
	return s.response(m)
}

// GetEnrollment returns the enrollment of a machine. A client calls it until an administrator
// approves the machine. The identity certificate is public data, and only the holder of the
// private key can use it.
func (s *EnrollmentService) GetEnrollment(
	ctx context.Context,
	req *api.GetEnrollmentRequest,
) (*api.EnrollResponse, error) {
	m, err := store.LookupMachine(ctx, s.db, req.GetMachineId())
	if errors.Is(err, store.ErrMachineNotFound) {
		return nil, status.Error(codes.NotFound, "the machine is not enrolled")
	}
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot look up the machine", "machine_id", req.GetMachineId(), "error", err)
		return nil, status.Error(codes.Unavailable, "cannot look up the machine")
	}
	return s.response(m)
}

// RenewIdentity returns a new identity certificate for the authenticated machine and its key.
// ponytail: the key of a machine does not change. To use a new key, the machine enrolls again.
func (s *EnrollmentService) RenewIdentity(
	ctx context.Context,
	_ *api.RenewIdentityRequest,
) (*api.RenewIdentityResponse, error) {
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

func (s *EnrollmentService) response(m store.Machine) (*api.EnrollResponse, error) {
	res := &api.EnrollResponse{MachineId: m.ID, State: enrollmentState(m.State)}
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

// enrollmentKey returns the name of the enrollment key in the metadata of ctx, or "" if the
// call has no key. A key that does not match or that expired gives an error.
func (s *EnrollmentService) enrollmentKey(ctx context.Context, now time.Time) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("authorization")
	if len(values) == 0 {
		return "", nil
	}
	key, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || key == "" {
		return "", errors.New("the authorization metadata must be \"Bearer <enrollment key>\"")
	}
	hash := identity.HashEnrollmentKey(key)
	for _, k := range s.keys {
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
