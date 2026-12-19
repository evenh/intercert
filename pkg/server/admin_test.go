package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"math/big"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// localChecks returns machineChecks with new renewal streams. Its notifications reach only
// this replica.
func localChecks() *machineChecks {
	c := &machineChecks{streams: localRenewals()}
	c.notify = func(_ context.Context, channel, payload string) error {
		c.handle(channel, payload)
		return nil
	}
	return c
}

// localRenewals returns renewal streams whose notifications reach only this replica.
func localRenewals() *renewalSubscriptions {
	r := &renewalSubscriptions{}
	r.notify = func(_ context.Context, dnsName string) error {
		r.deliver(dnsName)
		return nil
	}
	return r
}

// newTestAdmin returns an AdminService on db. It has no certificates and cannot renew.
func newTestAdmin(db *sql.DB, logger *slog.Logger) *AdminService {
	return NewAdminService(db, noCertificate, localChecks(), nil, logger)
}

func withPrincipal(ctx context.Context, r role) context.Context {
	return context.WithValue(ctx, principalKey{}, principal{subject: "user-1", name: "Ada", role: r})
}

// TestAdminService makes sure that the roles apply, and that each decision changes the state and
// adds an audit entry with the actor.
func TestAdminService(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	if _, err := store.EnrollMachine(ctx, db, store.Machine{
		ID: "m1", Hostname: "web1", State: store.MachinePending, PublicKey: []byte{1},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RequestName(ctx, db, "m1", "vault.example.com", 10); err != nil {
		t.Fatal(err)
	}
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	viewer, admin := withPrincipal(ctx, roleViewer), withPrincipal(ctx, roleAdmin)
	approve := &api.ApproveMachineRequest{MachineId: "m1"}

	if _, err := s.ListMachines(withPrincipal(ctx, roleNone), &api.ListMachinesRequest{}); status.Code(err) !=
		codes.PermissionDenied {
		t.Errorf("ListMachines without a role = %v, want PermissionDenied", err)
	}
	if _, err := s.ListMachines(ctx, &api.ListMachinesRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("ListMachines without a principal = %v, want Unauthenticated", err)
	}
	list, err := s.ListMachines(viewer, &api.ListMachinesRequest{})
	if err != nil || len(list.GetMachines()) != 1 || len(list.GetMachines()[0].GetNames()) != 1 ||
		list.GetMachines()[0].GetNames()[0].GetState() != api.NameState_NAME_STATE_PENDING {
		t.Fatalf("ListMachines = %v, %v, want m1 with one pending name", list, err)
	}
	if _, err = s.ApproveMachine(viewer, approve); status.Code(err) != codes.PermissionDenied {
		t.Errorf("ApproveMachine as viewer = %v, want PermissionDenied", err)
	}
	approved, err := s.ApproveMachine(admin, approve)
	if err != nil || approved.GetMachine().GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		t.Fatalf("ApproveMachine = %v, %v", approved, err)
	}
	if _, err = s.RevokeMachine(admin, &api.RevokeMachineRequest{MachineId: "none"}); status.Code(err) !=
		codes.NotFound {
		t.Errorf("RevokeMachine of an unknown machine = %v, want NotFound", err)
	}
	decided, err := s.DecideNames(admin, &api.DecideNamesRequest{
		MachineId: "m1", State: api.NameState_NAME_STATE_DENIED, DnsNames: []string{"vault.example.com"},
	})
	if err != nil || decided.GetMachine().GetNames()[0].GetState() != api.NameState_NAME_STATE_DENIED {
		t.Fatalf("DecideNames = %v, %v", decided, err)
	}
	for _, bad := range []*api.DecideNamesRequest{
		{MachineId: "m1", State: api.NameState_NAME_STATE_PENDING},
		{MachineId: "m1", State: api.NameState_NAME_STATE_ALLOWED, DnsNames: []string{"a..b"}},
	} {
		if _, err = s.DecideNames(admin, bad); status.Code(err) != codes.InvalidArgument {
			t.Errorf("DecideNames(%v) = %v, want InvalidArgument", bad, err)
		}
	}

	checkAudit(viewer, t, s)
	who, err := s.WhoAmI(withPrincipal(ctx, roleNone), &api.WhoAmIRequest{})
	if err != nil || who.GetSubject() != "user-1" || who.GetRole() != "" {
		t.Errorf("WhoAmI = %v, %v", who, err)
	}
}

// checkAudit makes sure that the audit has the two decisions of TestAdminService.
func checkAudit(viewer context.Context, t *testing.T, s *AdminService) {
	t.Helper()
	audit, err := s.ListAudit(viewer, &api.ListAuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range audit.GetEntries() {
		if e.GetActor() != "Ada (user-1)" || e.GetMachineId() != "m1" {
			t.Errorf("audit entry = %v, want actor Ada (user-1) and machine m1", e)
		}
		actions = append(actions, e.GetAction())
	}
	if !slices.Equal(actions, []string{"deny_names", "approve_machine"}) {
		t.Errorf("audit actions = %v, want the newest first", actions)
	}
}

// TestMachineOnline makes sure that a machine is online if the server saw it in the last minute.
func TestMachineOnline(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		seen time.Duration // The time since the last call. 0 means never.
		want bool
	}{
		{"never seen", 0, false},
		{"seen now", time.Second, true},
		{"at the limit", onlineWindow - time.Second, true},
		{"too old", onlineWindow + time.Second, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := store.Machine{ID: "m1"}
			if tt.seen > 0 {
				m.LastSeen = time.Now().Add(-tt.seen)
			}
			if got := toAPIMachine(m, nil).GetOnline(); got != tt.want {
				t.Errorf("online = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestRenewCertificate makes sure that only an admin can renew, that the name needs a stored
// certificate, that a name has one forced renewal each hour, and that the audit has each try.
func TestRenewCertificate(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	var renewed []string
	var renewErr error
	certificate := func(_ context.Context, name string) (*x509.Certificate, error) {
		if name == "web.example.com" || name == "bad.example.com" {
			return &x509.Certificate{SerialNumber: big.NewInt(1)}, nil
		}
		return nil, fs.ErrNotExist
	}
	renew := func(_ context.Context, name string) error {
		renewed = append(renewed, name)
		return renewErr
	}
	s := NewAdminService(db, certificate, localChecks(), renew, slog.New(slog.DiscardHandler))
	call := func(c context.Context, name string) codes.Code {
		_, err := s.RenewCertificate(c, &api.RenewCertificateRequest{DnsName: name})
		return status.Code(err)
	}
	admin := withPrincipal(ctx, roleAdmin)
	for _, tt := range []struct {
		name string
		ctx  context.Context //nolint:containedctx // The test table has one context for each case.
		dns  string
		want codes.Code
	}{
		{"viewer", withPrincipal(ctx, roleViewer), "web.example.com", codes.PermissionDenied},
		{"invalid name", admin, "not a name", codes.InvalidArgument},
		{"no certificate", admin, "other.example.com", codes.NotFound},
		{"renewed", admin, "web.example.com", codes.OK},
		{"again at once", admin, "web.example.com", codes.ResourceExhausted},
	} {
		if got := call(tt.ctx, tt.dns); got != tt.want {
			t.Errorf("%s: code = %s, want %s", tt.name, got, tt.want)
		}
	}
	if !slices.Equal(renewed, []string{"web.example.com"}) {
		t.Errorf("renewed = %v, want only web.example.com", renewed)
	}
	// A failed renewal does not start the wait, and the audit has the failure.
	renewErr = errors.New("the ACME CA refused")
	if got := call(admin, "bad.example.com"); got != codes.Unavailable {
		t.Errorf("failed renewal: code = %s, want Unavailable", got)
	}
	renewErr = nil
	if got := call(admin, "bad.example.com"); got != codes.OK {
		t.Errorf("renewal after a failure: code = %s, want OK", got)
	}
	actions, err := store.ListAdminActions(ctx, db, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range actions {
		got = append(got, a.Action+" "+a.DNSNames[0])
	}
	slices.Sort(got)
	want := []string{
		"renew_certificate bad.example.com", "renew_certificate web.example.com",
		"renew_certificate_failed bad.example.com",
	}
	if !slices.Equal(got, want) {
		t.Errorf("audit = %v, want %v", got, want)
	}
}

// TestMarkSuperseded makes sure that an offline machine points at the newer machine with the same
// hostname and enrollment key, and that other machines stay unmarked.
func TestMarkSuperseded(t *testing.T) {
	t.Parallel()
	approved := api.EnrollmentState_ENROLLMENT_STATE_APPROVED
	machine := func(id, host, key string, seen int64, online bool, state api.EnrollmentState) *api.Machine {
		return &api.Machine{Id: id, Hostname: host, EnrollmentKey: key, LastSeen: seen, Online: online, State: state}
	}
	machines := []*api.Machine{
		machine("new", "w1", "k", 300, true, approved),
		machine("old", "w1", "k", 200, false, approved),
		machine("older", "w1", "k", 100, false, approved),
		machine("other-key", "w1", "k2", 50, false, approved),
		machine("other-host", "w2", "k", 50, false, approved),
		machine("no-key", "w3", "", 50, false, approved),
		machine("no-key2", "w3", "", 60, false, approved),
		machine("revoked", "w1", "k", 10, false, api.EnrollmentState_ENROLLMENT_STATE_REVOKED),
	}
	markSuperseded(machines)
	want := map[string]string{"old": "new", "older": "new", "revoked": "new"}
	for _, m := range machines {
		if got := m.GetSupersededBy(); got != want[m.GetId()] {
			t.Errorf("%s: superseded_by = %q, want %q", m.GetId(), got, want[m.GetId()])
		}
	}
}

// TestDeleteMachine makes sure that only an admin deletes, that a revoked machine goes too, that an
// online machine goes, that the audit has the delete, and that the names go with the machine.
func TestDeleteMachine(t *testing.T) {
	t.Parallel()
	ctx, db := t.Context(), storetest.OpenDB(t)
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	viewer, admin := withPrincipal(ctx, roleViewer), withPrincipal(ctx, roleAdmin)
	for _, id := range []string{"idle", "online", "revoked"} {
		if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: id, Hostname: id, State: store.MachineApproved, PublicKey: []byte(id)}); err != nil {
			t.Fatal(err)
		}
	}
	// EnrollMachine sets last_seen to now, so make "idle" and "revoked" old.
	if _, err := db.ExecContext(ctx, "UPDATE machines SET last_seen = now() - interval '1 hour' WHERE id <> 'online'"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMachineState(ctx, db, "revoked", store.MachineRevoked); err != nil {
		t.Fatal(err)
	}
	if err := store.DecideNames(ctx, db, "idle", store.NameAllowed, []string{"a.example.com"}); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name string
		ctx  context.Context //nolint:containedctx // The test table holds the caller of each case.
		id   string
		want codes.Code
	}{
		{"viewer", viewer, "idle", codes.PermissionDenied},
		{"unknown", admin, "none", codes.NotFound},
		{"revoked", admin, "revoked", codes.OK},
		{"online", admin, "online", codes.OK},
		{"idle", admin, "idle", codes.OK},
		{"idle again", admin, "idle", codes.NotFound},
	} {
		if _, err := s.DeleteMachine(tt.ctx, &api.DeleteMachineRequest{MachineId: tt.id}); status.Code(err) != tt.want {
			t.Errorf("%s: DeleteMachine = %v, want %v", tt.name, err, tt.want)
		}
	}
	machines, err := store.ListMachines(ctx, db)
	if err != nil || len(machines) != 0 {
		t.Fatalf("ListMachines = %v, %v, want no machines", machines, err)
	}
	if names, listErr := store.ListNames(ctx, db); listErr != nil || len(names) != 0 {
		t.Errorf("ListNames = %v, %v, want no names", names, listErr)
	}
	actions, err := store.ListAdminActions(ctx, db, 10)
	if err != nil || len(actions) != 3 || actions[0].Action != "delete_machine" || actions[0].MachineID != "idle" ||
		actions[0].Detail != "hostname idle" || actions[1].MachineID != "online" || actions[2].MachineID != "revoked" {
		t.Errorf("audit = %v, %v, want delete_machine of idle, online and revoked", actions, err)
	}
}

// TestReconcileMachine makes sure that ReconcileMachine and an allowed name push events to the
// stream of the machine at once, and that a denied name does not.
func TestReconcileMachine(t *testing.T) {
	t.Parallel()
	ctx, db := t.Context(), storetest.OpenDB(t)
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	renewals := s.checks.streams
	viewer, admin := withPrincipal(ctx, roleViewer), withPrincipal(ctx, roleAdmin)
	for id, state := range map[string]store.MachineState{"ok": store.MachineApproved, "pending": store.MachinePending} {
		if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: id, Hostname: id, State: state, PublicKey: []byte(id)}); err != nil {
			t.Fatal(err)
		}
	}
	events, stop := renewals.subscribe("ok", []string{"a.example.com"})
	defer stop()

	for _, tt := range []struct {
		name string
		ctx  context.Context //nolint:containedctx // The test table holds the caller of each case.
		id   string
		want codes.Code
	}{
		{"viewer", viewer, "ok", codes.PermissionDenied},
		{"unknown", admin, "none", codes.NotFound},
		{"pending", admin, "pending", codes.FailedPrecondition},
		{"approved", admin, "ok", codes.OK},
	} {
		if _, err := s.ReconcileMachine(tt.ctx, &api.ReconcileMachineRequest{MachineId: tt.id}); status.Code(err) != tt.want {
			t.Errorf("%s: ReconcileMachine = %v, want %v", tt.name, err, tt.want)
		}
	}
	if len(events) != 1 {
		t.Fatalf("got %d events after a reconcile, want 1", len(events))
	}
	<-events
	decide := func(state api.NameState) {
		t.Helper()
		if _, err := s.DecideNames(admin, &api.DecideNamesRequest{
			MachineId: "ok", State: state, DnsNames: []string{"a.example.com"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(api.NameState_NAME_STATE_DENIED)
	if len(events) != 0 {
		t.Fatal("a denied name sent an event")
	}
	decide(api.NameState_NAME_STATE_ALLOWED)
	if len(events) != 1 {
		t.Fatalf("got %d events after an allowed name, want 1", len(events))
	}
}
