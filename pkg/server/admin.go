package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"strings"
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
	// minRenewInterval is the shortest time between two forced renewals of one name. The ACME CA
	// limits the number of certificates for the same names, so a repeat can lock the name.
	minRenewInterval = time.Hour
	// renewTimeout is the longest time of a forced renewal. The DNS-01 challenge can wait for
	// the DNS propagation.
	renewTimeout = 10 * time.Minute
	// renewLease is the time that a claim lasts without a heartbeat. If a replica stops during a
	// renewal, another replica can claim the name after this time.
	renewLease = time.Minute
	// renewHeartbeat is the time between two extensions of the lease.
	renewHeartbeat = renewLease / 3
)

// AdminService is the gRPC service for administrators. The authenticator puts the principal of
// the verified token in ctx. Each method makes sure that the principal has the role. The web UI
// calls the same methods in the process.
type AdminService struct {
	api.UnimplementedAdminServiceServer

	db          *sql.DB
	certificate certificateFunc
	checks      *machineChecks
	// renew renews the certificate of a DNS name now, also if it is not near its expiry.
	renew  func(ctx context.Context, dnsName string) error
	logger *slog.Logger
}

// certificateFunc returns the leaf certificate that intercert has now for a DNS name, or
// [fs.ErrNotExist].
type certificateFunc func(ctx context.Context, dnsName string) (*x509.Certificate, error)

// NewAdminService returns an AdminService on db. certificate returns the certificate that
// intercert has now for a DNS name, or [fs.ErrNotExist]. checks sends check requests to the
// machines. renew renews a certificate.
func NewAdminService(
	db *sql.DB,
	certificate certificateFunc,
	checks *machineChecks,
	renew func(ctx context.Context, dnsName string) error,
	logger *slog.Logger,
) *AdminService {
	return &AdminService{db: db, certificate: certificate, checks: checks, renew: renew, logger: logger}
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
	markSuperseded(res.GetMachines())
	return res, nil
}

// markSuperseded sets SupersededBy on each machine that is not online and that has a newer
// machine with the same hostname and the same enrollment key. A machine that enrolled again
// with a new key file looks like this. The newer machine is the one that was seen last. A
// machine without a key, and a machine that an administrator denied or revoked, never
// supersedes another machine.
func markSuperseded(machines []*api.Machine) {
	type group struct{ hostname, key string }
	newest := map[group]*api.Machine{}
	for _, m := range machines {
		if m.GetEnrollmentKey() == "" || m.GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
			continue
		}
		g := group{m.GetHostname(), m.GetEnrollmentKey()}
		if n, ok := newest[g]; !ok || m.GetLastSeen() > n.GetLastSeen() {
			newest[g] = m
		}
	}
	for _, m := range machines {
		n, ok := newest[group{m.GetHostname(), m.GetEnrollmentKey()}]
		if ok && n != m && !m.GetOnline() && n.GetLastSeen() > m.GetLastSeen() {
			m.SupersededBy = n.GetId()
		}
	}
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

// DeleteMachine removes a machine, also a machine that is online. The machine then has no record,
// so each call of the machine fails, and its renewal stream ends. This is a revoke that also
// removes the names and the certificate status. A deleted machine can enroll again, also a revoked
// one: the delete removes the record that stopped the machine from enrolling again with the same
// key. An administrator can also approve a revoked machine, so a delete gives no more power.
func (s *AdminService) DeleteMachine(ctx context.Context, req *api.DeleteMachineRequest) (*api.DeleteMachineResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	id := req.GetMachineId()
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		// Lock the row, so that a call of the machine cannot come between the lookup and the delete.
		m, lookupErr := store.LockMachine(ctx, tx, id)
		if lookupErr != nil {
			return lookupErr
		}
		if delErr := store.DeleteMachine(ctx, tx, id); delErr != nil {
			return delErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{
			Actor: p.actor(), Action: "delete_machine", MachineID: id, Detail: "hostname " + m.Hostname,
		})
	})
	if err != nil {
		return nil, s.machineError(ctx, id, err)
	}
	return &api.DeleteMachineResponse{}, nil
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
	err = s.audited(ctx, store.AdminAction{Actor: p.actor(), Action: action, MachineID: id, DNSNames: req.GetDnsNames()},
		func(tx *sql.Tx) error { return store.DecideNames(ctx, tx, id, state, req.GetDnsNames()) })
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	if state == store.NameAllowed {
		s.reconcileNow(ctx, id) // The client waits for the decision, so it gets its certificate now.
	}
	m, err := s.machine(ctx, id)
	if err != nil {
		return nil, err
	}
	return &api.DecideNamesResponse{Machine: m}, nil
}

// reconcileNow tells the machine to ask for its certificates again, or all machines if machineID
// is empty. A failure only logs. The machine then reconciles at its next interval, or when an
// administrator calls ReconcileMachine.
func (s *AdminService) reconcileNow(ctx context.Context, machineID string) {
	if err := s.checks.reconcile(context.WithoutCancel(ctx), machineID); err != nil {
		s.logger.WarnContext(ctx, "cannot tell the machines to reconcile", "machine_id", machineID, "error", err)
	}
}

// ReconcileMachine makes a machine ask for all of its certificates again now. The server sends
// the certificates that it has and orders no new certificate, so a CA limit does not apply. It is
// the manual retry for a machine that missed a change. A machine that is offline reconciles when
// it connects again.
func (s *AdminService) ReconcileMachine(ctx context.Context, req *api.ReconcileMachineRequest) (*api.ReconcileMachineResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	id := req.GetMachineId()
	if _, err = s.approvedMachine(ctx, id); err != nil {
		return nil, err
	}
	if err = s.checks.reconcile(ctx, id); err != nil {
		return nil, s.unavailable(ctx, err)
	}
	auditCtx, cancel := writeContext(ctx)
	defer cancel()
	if auditErr := store.RecordAdminAction(auditCtx, s.db, store.AdminAction{
		Actor: p.actor(), Action: "reconcile_machine", MachineID: id,
	}); auditErr != nil {
		s.logger.ErrorContext(ctx, "cannot write the audit entry", "machine_id", id, "error", auditErr)
	}
	return &api.ReconcileMachineResponse{}, nil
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
			Detail: a.Detail,
		})
	}
	return res, nil
}

// RenewCertificate renews the certificate of a name now. The name must have a certificate in
// storage. CertMagic sends the renewal event, and the machines get the new certificate through
// their renewal streams. One name can have one forced renewal each hour.
// The database holds the claim, so the limit is the same on all replicas.
func (s *AdminService) RenewCertificate(ctx context.Context, req *api.RenewCertificateRequest) (*api.RenewCertificateResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(req.GetDnsName()))
	if !validDNSName(name) {
		return nil, status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name", req.GetDnsName())
	}
	if _, err = s.certificate(ctx, name); errors.Is(err, fs.ErrNotExist) {
		return nil, status.Errorf(codes.NotFound, "intercert has no certificate for %s", name)
	} else if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	if why, blockErr := acmeBlocked(ctx, s.db, name); blockErr != nil {
		return nil, s.unavailable(ctx, blockErr)
	} else if why != "" {
		return nil, status.Errorf(codes.ResourceExhausted, "a renewal of %s will break a rate limit of the CA: %s", name, why)
	}
	// The claim is in the database, so that all replicas share the limit, and only one replica
	// renews a name at a time.
	claimed, wait, err := store.ClaimRenewal(ctx, s.db, name, minRenewInterval, renewLease)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	if claimed.IsZero() {
		return nil, status.Errorf(codes.ResourceExhausted,
			"%s had a forced renewal not long ago. Try again in %s", name, wait.Round(time.Minute))
	}
	// The renewal must finish also if the caller leaves, so the ACME order does not stop half way.
	renewCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), renewTimeout)
	defer cancel()
	s.logger.InfoContext(ctx, "forced renewal", "dns_name", name, "actor", p.actor())
	stopBeat := s.holdClaim(renewCtx, name, claimed)
	action, detail := "renew_certificate", ""
	err = s.renew(renewCtx, name)
	stopBeat()
	var (
		cert    *x509.Certificate
		certErr error
	)
	if err != nil {
		action, detail = "renew_certificate_failed", clip(err.Error())
		// A failed renewal does not start the wait, so that the administrator can try again.
		releaseCtx, cancelRelease := writeContext(ctx)
		relErr := store.ReleaseRenewal(releaseCtx, s.db, name, claimed)
		cancelRelease()
		if relErr != nil {
			s.logger.ErrorContext(ctx, "cannot release the renewal claim", "dns_name", name, "error", relErr)
		}
		s.logger.ErrorContext(ctx, "the forced renewal failed", "dns_name", name, "error", err)
	} else {
		s.finishClaim(ctx, name, claimed)
		if cert, certErr = s.certificate(ctx, name); certErr == nil {
			detail = "new serial " + tlscheck.Info(cert).GetSerial()
		}
	}
	// The audit entry also records a failure, because the ACME CA counted the attempt.
	auditCtx, cancelAudit := writeContext(ctx)
	defer cancelAudit()
	if auditErr := store.RecordAdminAction(auditCtx, s.db, store.AdminAction{
		Actor: p.actor(), Action: action, DNSNames: []string{name}, Detail: detail,
	}); auditErr != nil {
		s.logger.ErrorContext(ctx, "cannot write the audit entry", "dns_name", name, "error", auditErr)
	}
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "cannot renew %s: %v", name, err)
	}
	if certErr != nil {
		return nil, s.unavailable(ctx, certErr)
	}
	return &api.RenewCertificateResponse{Certificate: tlscheck.Info(cert)}, nil
}

func (s *AdminService) decideMachine(ctx context.Context, id string, state store.MachineState, action string) (*api.Machine, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	err = s.audited(ctx, store.AdminAction{Actor: p.actor(), Action: action, MachineID: id},
		func(tx *sql.Tx) error { return store.SetMachineState(ctx, tx, id, state) })
	if err != nil {
		return nil, s.machineError(ctx, id, err)
	}
	if state == store.MachineApproved {
		// An approved machine can now get the names that the policy allows.
		s.reconcileNow(ctx, id)
	}
	return s.machine(ctx, id)
}

// machine returns the machine id with its names.
func (s *AdminService) machine(ctx context.Context, id string) (*api.Machine, error) {
	m, err := store.LookupMachine(ctx, s.db, id)
	if err != nil {
		return nil, s.machineError(ctx, id, err)
	}
	// ponytail: reads the names of all machines. Fewer than 500 machines are expected.
	names, err := store.ListNames(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	out := toAPIMachine(m, names)
	if err = s.markSupersededOne(ctx, out); err != nil {
		return nil, err
	}
	statuses, err := store.ListStatus(ctx, s.db, id)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	for _, st := range statuses {
		a := toAPIStatus(st)
		if c, certErr := s.certificate(ctx, st.DNSName); certErr == nil {
			a.Current = tlscheck.Info(c)
		}
		out.Certificates = append(out.Certificates, a)
	}
	return out, nil
}

// markSupersededOne sets SupersededBy of m. It reads the other machines.
func (s *AdminService) markSupersededOne(ctx context.Context, m *api.Machine) error {
	all, err := store.ListMachines(ctx, s.db)
	if err != nil {
		return s.unavailable(ctx, err)
	}
	machines := []*api.Machine{m}
	for _, o := range all {
		if o.ID != m.GetId() && o.Hostname == m.GetHostname() {
			machines = append(machines, toAPIMachine(o, nil))
		}
	}
	markSuperseded(machines)
	return nil
}

func (s *AdminService) unavailable(ctx context.Context, err error) error {
	s.logger.ErrorContext(ctx, "the database call failed", "error", err)
	return status.Error(codes.Unavailable, "the database is not available")
}

// machineError returns NotFound if the machine id does not exist, and Unavailable for another
// error. err must not be nil.
func (s *AdminService) machineError(ctx context.Context, id string, err error) error {
	if errors.Is(err, store.ErrMachineNotFound) {
		return status.Errorf(codes.NotFound, "no machine %s", id)
	}
	return s.unavailable(ctx, err)
}

// approvedMachine returns the machine with the ID id. If the machine is not approved, it
// returns FailedPrecondition.
func (s *AdminService) approvedMachine(ctx context.Context, id string) (store.Machine, error) {
	m, err := store.LookupMachine(ctx, s.db, id)
	if err != nil {
		return store.Machine{}, s.machineError(ctx, id, err)
	}
	if m.State != store.MachineApproved {
		return store.Machine{}, status.Errorf(codes.FailedPrecondition, "machine %s is %s, not approved", m.Hostname, m.State)
	}
	return m, nil
}

// audited runs change and writes the audit entry a in the same transaction.
func (s *AdminService) audited(ctx context.Context, a store.AdminAction, change func(tx *sql.Tx) error) error {
	return store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := change(tx); err != nil {
			return err
		}
		return store.RecordAdminAction(ctx, tx, a)
	})
}

// online reports whether a machine that the server saw last at lastSeen is online now.
func online(lastSeen time.Time) bool {
	return !lastSeen.IsZero() && time.Since(lastSeen) <= onlineWindow
}

// toAPIMachine returns m with the names of m from names.
func toAPIMachine(m store.Machine, names []store.MachineName) *api.Machine {
	out := &api.Machine{
		Id: m.ID, Hostname: m.Hostname, State: enrollmentState(m.State), EnrollmentKey: m.EnrollmentKey,
		LastIp: m.LastIP, Created: m.Created.Unix(), Online: online(m.LastSeen),
	}
	if !m.LastSeen.IsZero() {
		out.LastSeen = m.LastSeen.Unix()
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

// holdClaim extends the lease of the claim of name until the returned function is called or ctx
// ends. A failed extension only logs, because the renewal itself is still valid.
func (s *AdminService) holdClaim(ctx context.Context, name string, claimed time.Time) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(renewHeartbeat):
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, renewHeartbeat)
				err := store.ExtendRenewal(attemptCtx, s.db, name, claimed, renewLease)
				cancelAttempt()
				if err != nil && ctx.Err() == nil {
					s.logger.WarnContext(ctx, "cannot extend the renewal claim", "dns_name", name, "error", err)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

// finishClaim ends the lease of the claim of name. A failure only logs. Then the claim looks like
// the claim of a stopped replica. The name can then have the next forced renewal after the lease
// and not after the interval. ponytail: the interval limit is lost only if the database fails at this point.
func (s *AdminService) finishClaim(ctx context.Context, name string, claimed time.Time) {
	ctx, cancel := writeContext(ctx)
	defer cancel()
	if err := store.FinishRenewal(ctx, s.db, name, claimed); err != nil {
		s.logger.ErrorContext(ctx, "cannot finish the renewal claim", "dns_name", name, "error", err)
	}
}
