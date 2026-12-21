package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3/acme"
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
	// revokeTimeout is the longest time of a revocation at the CA.
	revokeTimeout = time.Minute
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
	renew func(ctx context.Context, dnsName string) error
	// revoke revokes a certificate at the CA because its key is compromised. If it is nil, the
	// server cannot replace the keys of a compromised machine.
	revoke func(ctx context.Context, cert *x509.Certificate) error
	logger *slog.Logger
	// background has the key replacements that continue after RevokeMachine returns.
	background sync.WaitGroup
	// stopping is closed when the server stops. The key replacements stop then. A nil channel
	// means that they never stop.
	stopping <-chan struct{}
}

// backgroundWait is the longest time that the server waits for the key replacements at shutdown.
const backgroundWait = 3 * time.Second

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

// nameQueue has the names that wait for a key replacement.
type nameQueue struct {
	mu    sync.Mutex
	names []string
}

// take returns the next name, or false if there is none.
func (q *nameQueue) take() (string, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.names) == 0 {
		return "", false
	}
	name := q.names[0]
	q.names = q.names[1:]
	return name, true
}

// takeAll returns the remaining names.
func (q *nameQueue) takeAll() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	names := q.names
	q.names = nil
	return names
}

// stopped reports whether the server is stopping.
func (s *AdminService) stopped() bool {
	select {
	case <-s.stopping:
		return true
	default:
		return false
	}
}

// untilStopped returns a context that ends when ctx ends or when the server stops.
func (s *AdminService) untilStopped(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-s.stopping:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// waitBackground waits until the key replacements end, but not longer than backgroundWait.
func (s *AdminService) waitBackground() {
	done := make(chan struct{})
	go func() {
		s.background.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(backgroundWait):
		s.logger.Warn("the key replacements did not end before the server stopped")
	}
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
	m, err := s.decideMachine(ctx, req.GetMachineId(), store.MachineApproved, "approve_machine", "")
	if err != nil {
		return nil, err
	}
	return &api.ApproveMachineResponse{Machine: m}, nil
}

// DenyMachine sets the state of the machine to denied.
func (s *AdminService) DenyMachine(ctx context.Context, req *api.DenyMachineRequest) (*api.DenyMachineResponse, error) {
	m, err := s.decideMachine(ctx, req.GetMachineId(), store.MachineDenied, "deny_machine", "")
	if err != nil {
		return nil, err
	}
	return &api.DenyMachineResponse{Machine: m}, nil
}

// RevokeMachine sets the state of the machine to revoked. The machine cannot use the server or
// enroll again with the same key. If compromised is true, the server also replaces the key of each
// name of the machine that has a certificate in storage (see replaceKey). These renewals continue
// after the response. An administrator can revoke a revoked machine again, for example to try a
// failed replacement again.
func (s *AdminService) RevokeMachine(ctx context.Context, req *api.RevokeMachineRequest) (*api.RevokeMachineResponse, error) {
	detail := ""
	if req.GetCompromised() {
		detail = "compromised"
	}
	m, err := s.decideMachine(ctx, req.GetMachineId(), store.MachineRevoked, "revoke_machine", detail)
	if err != nil {
		return nil, err
	}
	res := &api.RevokeMachineResponse{Machine: m}
	if !req.GetCompromised() {
		return res, nil
	}
	if err = store.MarkCompromised(ctx, s.db, m.GetId()); err != nil {
		return nil, s.unavailable(ctx, err)
	}
	if res.RenewingNames, err = s.certificateNames(ctx, m.GetId()); err != nil {
		return nil, err
	}
	p, _ := principalFrom(ctx) // decideMachine made sure that the call has a principal.
	bg := context.WithoutCancel(ctx)
	q := &nameQueue{names: slices.Clone(res.GetRenewingNames())}
	done := make(chan struct{})
	// ponytail: one name after the other, so that a machine with many names does not start many
	// ACME orders at once. Each name can take up to renewTimeout. A renewal in progress stops
	// when the server stops, and its audit entry is replace_key_failed.
	s.background.Go(func() {
		defer close(done)
		for !s.stopped() {
			name, ok := q.take()
			if !ok {
				return
			}
			if s.stopped() { // The server stopped after take. The stop goroutine does not see this name.
				s.auditKeyReplacement(bg, p, m.GetId(), name, "replace_key_failed", "the server stopped before the key replacement")
				return
			}
			s.replaceKey(bg, p, m.GetId(), name)
		}
	})
	// When the server stops, the audit gets an entry for each name at once. The name in progress
	// can take minutes, and the process does not wait for it.
	s.background.Go(func() {
		select {
		case <-s.stopping:
		case <-done:
		}
		if !s.stopped() {
			return
		}
		for _, name := range q.takeAll() {
			s.auditKeyReplacement(bg, p, m.GetId(), name, "replace_key_failed", "the server stopped before the key replacement")
		}
	})
	return res, nil
}

// certificateNames returns the names of the machine id that have a certificate in storage.
func (s *AdminService) certificateNames(ctx context.Context, id string) ([]string, error) {
	all, err := store.MachineDNSNames(ctx, s.db, id)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	var names []string
	for _, name := range all {
		_, certErr := s.certificate(ctx, name)
		switch {
		case certErr == nil:
			names = append(names, name)
		case !errors.Is(certErr, fs.ErrNotExist):
			return nil, s.unavailable(ctx, certErr)
		}
	}
	return names, nil
}

// replaceKey gets a new key and certificate for name, and then revokes the old certificate at the
// CA. The other machines with the name get the new certificate through their renewal streams. If
// the renewal fails, the old certificate stays valid, so that these machines keep a certificate
// that works. Before it replaces the key, it tries again to revoke the certificates that an earlier
// replacement left (see revokePending). If the server got a certificate for the name after the
// first revoke of the machine as compromised, the key is already new, so a retry only revokes the
// pending certificates. The audit entry records the result, also a failure.
func (s *AdminService) replaceKey(ctx context.Context, p principal, machineID, name string) {
	action := "replace_key"
	note := s.revokePending(ctx, name)
	var detail string
	var err error
	if s.keyReplaced(ctx, machineID, name) {
		detail = "the server already replaced the key"
	} else {
		detail, err = s.renewAndRevoke(ctx, p, name)
	}
	if err != nil {
		action, detail = "replace_key_failed", status.Convert(err).Message()
		s.logger.ErrorContext(ctx, "cannot replace the key of a name of a compromised machine",
			"dns_name", name, "machine_id", machineID, "error", err)
	} else {
		s.logger.InfoContext(ctx, "replaced the key of a name of a compromised machine",
			"dns_name", name, "machine_id", machineID, "detail", detail)
	}
	if note != "" {
		detail = note + ". " + detail
	}
	s.auditKeyReplacement(ctx, p, machineID, name, action, clip(detail))
}

// keyReplaced reports whether the server got a certificate for name after the first revoke of
// the machine as compromised. A read error gives false, so that the server renews again.
func (s *AdminService) keyReplaced(ctx context.Context, machineID, name string) bool {
	at, err := store.CompromisedAt(ctx, s.db, machineID)
	if err == nil && !at.IsZero() {
		var found bool
		if found, err = store.ObtainedSince(ctx, s.db, name, at); found {
			return true
		}
	}
	if err != nil {
		s.logger.WarnContext(ctx, "cannot read if the key was replaced", "dns_name", name, "machine_id", machineID, "error", err)
	}
	return false
}

// revokePending revokes at the CA each certificate of name that an earlier key replacement could
// not revoke. It removes the row of a certificate that the CA revoked, or that has expired and
// needs no revoke. It returns a short text for the audit entry, or an empty text if no
// certificate waited. A failure stays in the table, and the next try is the next compromised
// revoke of a machine with the name. This runs before the renewal, because the limit of one
// forced renewal each hour can stop the renewal.
func (s *AdminService) revokePending(ctx context.Context, name string) string {
	if s.revoke == nil {
		return ""
	}
	pending, err := store.ListPendingRevocations(ctx, s.db, name)
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot read the pending revocations", "dns_name", name, "error", err)
		return "cannot read the pending revocations"
	}
	if len(pending) == 0 {
		return ""
	}
	// The certificate in storage is the live one. A pending row for it must not be revoked: the
	// renewal did not finish, or the server did not store the new certificate yet.
	live, liveErr := s.certificate(ctx, name)
	if liveErr != nil && !errors.Is(liveErr, fs.ErrNotExist) {
		s.logger.ErrorContext(ctx, "cannot read the stored certificate, so no pending revocation ran", "dns_name", name, "error", liveErr)
		return "cannot read the stored certificate"
	}
	var notes []string
	for _, r := range pending {
		cert, parseErr := parseCertificatePEM(r.Certificate)
		if parseErr != nil {
			// The CA can never revoke this row, so it must not stay and keep the alert on.
			s.logger.ErrorContext(ctx, "removed a pending revocation that has no readable certificate", "dns_name", name, "id", r.ID, "error", parseErr)
			notes = append(notes, fmt.Sprintf("removed the unreadable pending revocation %d", r.ID))
			s.removePending(ctx, name, r.Certificate)
			continue
		}
		serial := tlscheck.Info(cert).GetSerial()
		if live != nil && live.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			continue
		}
		if cert.NotAfter.After(time.Now()) {
			revokeCtx, cancel := context.WithTimeout(ctx, revokeTimeout)
			revokeErr := s.revoke(revokeCtx, cert)
			cancel()
			if revokeErr != nil && !alreadyRevoked(revokeErr) {
				s.logger.ErrorContext(ctx, "cannot revoke an earlier certificate again", "dns_name", name, "serial", serial, "error", revokeErr)
				notes = append(notes, "cannot revoke the earlier serial "+serial)
				continue
			}
			notes = append(notes, "revoked the earlier serial "+serial)
		}
		s.removePending(ctx, name, r.Certificate)
	}
	return strings.Join(notes, ". ")
}

// removePending removes a pending revocation. A failure only goes to the log.
func (s *AdminService) removePending(ctx context.Context, name, certPEM string) {
	writeCtx, cancel := writeContext(ctx)
	defer cancel()
	if err := store.DeletePendingRevocation(writeCtx, s.db, name, certPEM); err != nil {
		s.logger.ErrorContext(ctx, "cannot remove a pending revocation", "dns_name", name, "error", err)
	}
}

// removePendingID removes the pending revocation of one attempt. A failure only goes to the log.
func (s *AdminService) removePendingID(ctx context.Context, name string, id int64) {
	writeCtx, cancel := writeContext(ctx)
	defer cancel()
	if err := store.DeletePendingRevocationByID(writeCtx, s.db, id); err != nil {
		s.logger.ErrorContext(ctx, "cannot remove a pending revocation", "dns_name", name, "error", err)
	}
}

// alreadyRevoked reports whether the CA says that it revoked the certificate before.
func alreadyRevoked(err error) bool {
	var problem acme.Problem
	return errors.As(err, &problem) && problem.Type == acme.ProblemTypeAlreadyRevoked
}

// parseCertificatePEM returns the first certificate of a PEM text.
func parseCertificatePEM(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("the text is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// auditKeyReplacement writes the audit entry of a key replacement. It does not stop if ctx is done.
func (s *AdminService) auditKeyReplacement(ctx context.Context, p principal, machineID, name, action, detail string) {
	auditCtx, cancel := writeContext(ctx)
	defer cancel()
	if auditErr := store.RecordAdminAction(auditCtx, s.db, store.AdminAction{
		Actor: p.actor(), Action: action, MachineID: machineID, DNSNames: []string{name}, Detail: detail,
	}); auditErr != nil {
		s.logger.ErrorContext(ctx, "cannot write the audit entry", "dns_name", name, "error", auditErr)
	}
}

// renewAndRevoke renews the certificate of name with a new key, and then revokes the old
// certificate with the reason keyCompromise. It does not revoke if the renewal fails. It returns
// the serials for the audit entry. Before the renewal, it records the old certificate as a pending
// revocation. If the server stops after the renewal and before the revoke, the next compromised
// revoke finds the row (see revokePending). The row stays until the CA revoked the certificate. It
// is removed if the renewal fails, because the old certificate is then the live one.
func (s *AdminService) renewAndRevoke(ctx context.Context, p principal, name string) (string, error) {
	if s.revoke == nil {
		return "", errors.New("the server cannot revoke a certificate")
	}
	old, err := s.certificate(ctx, name)
	if err != nil {
		return "", fmt.Errorf("read the old certificate: %w", err)
	}
	oldSerial := tlscheck.Info(old).GetSerial()
	writeCtx, cancelWrite := writeContext(ctx)
	defer cancelWrite()
	oldPEM := string(pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: old.Raw}))
	pendingID, err := store.AddPendingRevocation(writeCtx, s.db, name, oldPEM, "the renewal did not finish")
	if err != nil {
		return "", fmt.Errorf("cannot record the old serial %s before the renewal: %w", oldSerial, err)
	}
	if _, err = s.forceRenew(ctx, p, name); err != nil {
		s.removePendingID(ctx, name, pendingID) // The old certificate is still the live one.
		return "", err
	}
	cert, err := s.certificate(ctx, name)
	if err != nil {
		return "", fmt.Errorf("read the new certificate: %w", err)
	}
	newSerial := tlscheck.Info(cert).GetSerial()
	// CertMagic makes a new key at each renewal, because ReusePrivateKeys is false. The check makes
	// sure that the server does not keep a compromised key.
	if bytes.Equal(old.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
		return "", fmt.Errorf("the new serial %s has the old key, so the server did not revoke the old serial %s", newSerial, oldSerial)
	}
	revokeCtx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	if err = s.revoke(revokeCtx, old); err != nil && !alreadyRevoked(err) {
		// The row stays. The next renewal replaces the new certificate, so it cannot find the old
		// one in storage. The table keeps it for the next compromised revoke (see revokePending).
		return "", fmt.Errorf("new serial %s, but cannot revoke the old serial %s. A new revoke as compromised tries again: %w", newSerial, oldSerial, err)
	}
	s.removePending(ctx, name, oldPEM)
	return fmt.Sprintf("new serial %s, revoked the old serial %s", newSerial, oldSerial), nil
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
	s.machineChanged(ctx, id)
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
	attempted, err := s.forceRenew(ctx, p, name)
	if !attempted {
		return nil, err
	}
	action, detail := "renew_certificate", ""
	var (
		cert    *x509.Certificate
		certErr error
	)
	if err != nil {
		action, detail = "renew_certificate_failed", clip(err.Error())
	} else if cert, certErr = s.certificate(ctx, name); certErr == nil {
		detail = "new serial " + tlscheck.Info(cert).GetSerial()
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

// forceRenew renews the certificate of name now, with the limits of a forced renewal: the rate
// limits of the CA and one forced renewal of a name each hour. The bool is false if a limit stopped
// the renewal before the CA saw it. Then the error is a gRPC status. Otherwise the error is the
// error of the renewal.
func (s *AdminService) forceRenew(ctx context.Context, p principal, name string) (bool, error) {
	if why, blockErr := acmeBlocked(ctx, s.db, name, true); blockErr != nil {
		return false, s.unavailable(ctx, blockErr)
	} else if why != "" {
		return false, status.Errorf(codes.ResourceExhausted, "a renewal of %s will break a rate limit of the CA: %s", name, why)
	}
	// The claim is in the database, so that all replicas share the limit, and only one replica
	// renews a name at a time.
	claimed, wait, err := store.ClaimRenewal(ctx, s.db, name, minRenewInterval, renewLease)
	if err != nil {
		return false, s.unavailable(ctx, err)
	}
	if claimed.IsZero() {
		return false, status.Errorf(codes.ResourceExhausted,
			"%s had a forced renewal not long ago. Try again in %s", name, wait.Round(time.Minute))
	}
	// The renewal must finish also if the caller leaves, so the ACME order does not stop half way.
	// It stops when the server stops, because the process does not wait for it.
	renewCtx, cancelStop := s.untilStopped(context.WithoutCancel(ctx))
	defer cancelStop()
	renewCtx, cancel := context.WithTimeout(renewCtx, renewTimeout)
	defer cancel()
	s.logger.InfoContext(ctx, "forced renewal", "dns_name", name, "actor", p.actor())
	stopBeat := s.holdClaim(renewCtx, name, claimed)
	err = s.renew(renewCtx, name)
	stopBeat()
	if err == nil {
		s.finishClaim(ctx, name, claimed)
		return true, nil
	}
	// A failed renewal does not start the wait, so that the administrator can try again.
	releaseCtx, cancelRelease := writeContext(ctx)
	relErr := store.ReleaseRenewal(releaseCtx, s.db, name, claimed)
	cancelRelease()
	if relErr != nil {
		s.logger.ErrorContext(ctx, "cannot release the renewal claim", "dns_name", name, "error", relErr)
	}
	s.logger.ErrorContext(ctx, "the forced renewal failed", "dns_name", name, "error", err)
	return true, err
}

func (s *AdminService) decideMachine(ctx context.Context, id string, state store.MachineState, action, detail string) (*api.Machine, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	err = s.audited(ctx, store.AdminAction{Actor: p.actor(), Action: action, MachineID: id, Detail: detail},
		func(tx *sql.Tx) error { return store.SetMachineState(ctx, tx, id, state) })
	if err != nil {
		return nil, s.machineError(ctx, id, err)
	}
	if state == store.MachineApproved {
		// An approved machine can now get the names that the policy allows.
		s.reconcileNow(ctx, id)
	} else {
		s.machineChanged(ctx, id)
	}
	return s.machine(ctx, id)
}

// machineChanged tells all replicas that the machine lost its access. Each replica drops its cached
// state of the machine and ends the renewal streams of the machine. A failure only logs. Then the
// cache entry ends after machineCacheTTL, and a stream ends at its next batch or presence record.
func (s *AdminService) machineChanged(ctx context.Context, id string) {
	notifyCtx, cancel := writeContext(ctx)
	defer cancel()
	if err := s.checks.notify(notifyCtx, store.ChannelMachine, id); err != nil {
		s.logger.WarnContext(ctx, "cannot tell the replicas about the new state of the machine", "machine_id", id, "error", err)
	}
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
