package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/tlscheck"
)

const (
	defaultAuditLimit = 100
	maxAuditLimit     = 1000
	// onlineWindow is the longest time since the last call that a machine is online.
	onlineWindow = time.Minute
)

// AdminService is the gRPC service for administrators. The authenticator puts the principal of
// the verified token in ctx. Each method makes sure that the principal has the role. The web UI
// calls the same methods in the process.
type AdminService struct {
	api.UnimplementedAdminServiceServer

	db *sql.DB
	// certificate returns the leaf certificate that intercert has now for a DNS name, or
	// fs.ErrNotExist.
	certificate func(ctx context.Context, dnsName string) (*x509.Certificate, error)
	checks      *machineChecks // Nil if the server cannot send check requests to machines.
	logger      *slog.Logger
}

// NewAdminService returns an AdminService on db. certificate returns the certificate that
// intercert has now for a DNS name, or [fs.ErrNotExist]. checks sends check requests to the
// machines.
func NewAdminService(
	db *sql.DB,
	certificate func(ctx context.Context, dnsName string) (*x509.Certificate, error),
	checks *machineChecks,
	logger *slog.Logger,
) *AdminService {
	return &AdminService{db: db, certificate: certificate, checks: checks, logger: logger}
}

// require returns the principal of the call if it has at least role r.
func require(ctx context.Context, r role) (principal, error) {
	p, ok := principalFrom(ctx)
	if !ok {
		return principal{}, status.Error(codes.Unauthenticated, "the call has no verified token")
	}
	if p.role < r {
		return principal{}, status.Errorf(codes.PermissionDenied, "the %s role is necessary", r)
	}
	return p, nil
}

// WhoAmI returns the principal of the call. It works without a role, so a user can see why a
// call fails.
func (s *AdminService) WhoAmI(ctx context.Context, _ *api.WhoAmIRequest) (*api.WhoAmIResponse, error) {
	p, err := require(ctx, roleNone)
	if err != nil {
		return nil, err
	}
	return &api.WhoAmIResponse{Subject: p.subject, Name: p.name, Role: p.role.String()}, nil
}

// ListMachines returns all machines with their names, the most recently seen first.
func (s *AdminService) ListMachines(ctx context.Context, _ *api.ListMachinesRequest) (*api.ListMachinesResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	machines, err := store.ListMachines(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	names, err := store.ListNames(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.ListMachinesResponse{}
	for _, m := range machines {
		res.Machines = append(res.Machines, toAPIMachine(m, names))
	}
	return res, nil
}

// GetMachine returns one machine with its names.
func (s *AdminService) GetMachine(ctx context.Context, req *api.GetMachineRequest) (*api.GetMachineResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	m, err := s.machine(ctx, req.GetMachineId())
	if err != nil {
		return nil, err
	}
	return &api.GetMachineResponse{Machine: m}, nil
}

// ApproveMachine sets the state of the machine to approved.
func (s *AdminService) ApproveMachine(ctx context.Context, req *api.ApproveMachineRequest) (*api.ApproveMachineResponse, error) {
	m, err := s.decideMachine(ctx, req.GetMachineId(), store.MachineApproved, "approve_machine")
	if err != nil {
		return nil, err
	}
	return &api.ApproveMachineResponse{Machine: m}, nil
}

// DenyMachine sets the state of the machine to denied.
func (s *AdminService) DenyMachine(ctx context.Context, req *api.DenyMachineRequest) (*api.DenyMachineResponse, error) {
	m, err := s.decideMachine(ctx, req.GetMachineId(), store.MachineDenied, "deny_machine")
	if err != nil {
		return nil, err
	}
	return &api.DenyMachineResponse{Machine: m}, nil
}

// RevokeMachine sets the state of the machine to revoked. The machine cannot use the server or
// enroll again with the same key.
func (s *AdminService) RevokeMachine(ctx context.Context, req *api.RevokeMachineRequest) (*api.RevokeMachineResponse, error) {
	m, err := s.decideMachine(ctx, req.GetMachineId(), store.MachineRevoked, "revoke_machine")
	if err != nil {
		return nil, err
	}
	return &api.RevokeMachineResponse{Machine: m}, nil
}

// DecideNames records the decision for names of a machine.
func (s *AdminService) DecideNames(ctx context.Context, req *api.DecideNamesRequest) (*api.DecideNamesResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	state, action := store.NameAllowed, "allow_names"
	switch req.GetState() {
	case api.NameState_NAME_STATE_ALLOWED:
	case api.NameState_NAME_STATE_DENIED:
		state, action = store.NameDenied, "deny_names"
	case api.NameState_NAME_STATE_UNSPECIFIED, api.NameState_NAME_STATE_PENDING:
		return nil, status.Error(codes.InvalidArgument, "the state must be allowed or denied")
	}
	for _, name := range req.GetDnsNames() {
		if !validDNSName(name) {
			return nil, status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name", name)
		}
	}
	id := req.GetMachineId()
	if _, err = s.machine(ctx, id); err != nil {
		return nil, err
	}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if decideErr := store.DecideNames(ctx, tx, id, state, req.GetDnsNames()); decideErr != nil {
			return decideErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{
			Actor: p.actor(), Action: action, MachineID: id, DNSNames: req.GetDnsNames(),
		})
	})
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	m, err := s.machine(ctx, id)
	if err != nil {
		return nil, err
	}
	return &api.DecideNamesResponse{Machine: m}, nil
}

// ListAudit returns the newest actions of administrators.
func (s *AdminService) ListAudit(ctx context.Context, req *api.ListAuditRequest) (*api.ListAuditResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	actions, err := store.ListAdminActions(ctx, s.db, min(limit, maxAuditLimit))
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.ListAuditResponse{}
	for _, a := range actions {
		res.Entries = append(res.Entries, &api.AuditEntry{
			Time: a.Time.Unix(), Actor: a.Actor, Action: a.Action, MachineId: a.MachineID, DnsNames: a.DNSNames,
		})
	}
	return res, nil
}

func (s *AdminService) decideMachine(ctx context.Context, id string, state store.MachineState, action string) (*api.Machine, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if setErr := store.SetMachineState(ctx, tx, id, state); setErr != nil {
			return setErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: action, MachineID: id})
	})
	if errors.Is(err, store.ErrMachineNotFound) {
		return nil, status.Errorf(codes.NotFound, "no machine %s", id)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	return s.machine(ctx, id)
}

// machine returns the machine id with its names.
func (s *AdminService) machine(ctx context.Context, id string) (*api.Machine, error) {
	m, err := store.LookupMachine(ctx, s.db, id)
	if errors.Is(err, store.ErrMachineNotFound) {
		return nil, status.Errorf(codes.NotFound, "no machine %s", id)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	// ponytail: reads the names of all machines. Fewer than 500 machines are expected.
	names, err := store.ListNames(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	out := toAPIMachine(m, names)
	statuses, err := store.ListStatus(ctx, s.db, id)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	for _, st := range statuses {
		a := toAPIStatus(st)
		if s.certificate != nil {
			if c, certErr := s.certificate(ctx, st.DNSName); certErr == nil {
				a.Current = tlscheck.Info(c)
			}
		}
		out.Certificates = append(out.Certificates, a)
	}
	return out, nil
}

func (s *AdminService) unavailable(ctx context.Context, err error) error {
	s.logger.ErrorContext(ctx, "the database call failed", "error", err)
	return status.Error(codes.Unavailable, "the database is not available")
}

// toAPIMachine returns m with the names of m from names.
func toAPIMachine(m store.Machine, names []store.MachineName) *api.Machine {
	out := &api.Machine{
		Id: m.ID, Hostname: m.Hostname, State: enrollmentState(m.State), EnrollmentKey: m.EnrollmentKey,
		LastIp: m.LastIP, Created: m.Created.Unix(),
	}
	if !m.LastSeen.IsZero() {
		out.LastSeen = m.LastSeen.Unix()
		out.Online = time.Since(m.LastSeen) <= onlineWindow
	}
	for _, n := range names {
		if n.MachineID == m.ID {
			out.Names = append(out.Names, &api.MachineName{DnsName: n.DNSName, State: nameState(n.State)})
		}
	}
	return out
}

func nameState(s store.NameState) api.NameState {
	switch s {
	case store.NamePending:
		return api.NameState_NAME_STATE_PENDING
	case store.NameAllowed:
		return api.NameState_NAME_STATE_ALLOWED
	case store.NameDenied:
		return api.NameState_NAME_STATE_DENIED
	}
	return api.NameState_NAME_STATE_UNSPECIFIED
}
