package server

import (
	"database/sql"
	"log/slog"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

func wantCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Errorf("%s: code = %s (%v), want %s", what, got, err, want)
	}
}

// TestAdminEnrollmentKeys makes sure that the secret works for an enrollment, that the server keeps
// only the hash, and that the rules and the roles limit the calls.
func TestAdminEnrollmentKeys(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	admin, viewer := withPrincipal(t.Context(), roleAdmin), withPrincipal(t.Context(), roleViewer)

	_, err := s.CreateEnrollmentKey(viewer, &api.CreateEnrollmentKeyRequest{Name: "ansible"})
	wantCode(t, "create as viewer", err, codes.PermissionDenied)
	_, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "Bad Name"})
	wantCode(t, "invalid name", err, codes.InvalidArgument)
	_, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "old", Expires: time.Now().Add(-time.Hour).Unix()})
	wantCode(t, "expiry in the past", err, codes.InvalidArgument)
	_, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "negative", MaxUses: -1})
	wantCode(t, "negative use limit", err, codes.InvalidArgument)

	res, err := s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{
		Name: "ansible", Expires: time.Now().Add(time.Hour).Unix(), MaxUses: 2,
	})
	if err != nil || res.GetSecret() == "" || res.GetKey().GetCreatedBy() != "Ada (user-1)" || res.GetKey().GetMaxUses() != 2 {
		t.Fatalf("create = %v, %v", res, err)
	}
	_, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "ansible"})
	wantCode(t, "same name", err, codes.AlreadyExists)

	// The secret is the key of an enrollment. The list does not have it.
	p := &policy{load: policyLoader(db)}
	cur, err := p.current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if name, keyErr := cur.enrollmentKey(withEnrollmentKey(t.Context(), res.GetSecret()), time.Now()); keyErr != nil || name != "ansible" {
		t.Errorf("enrollmentKey(secret) = %q, %v, want ansible", name, keyErr)
	}
	list, err := s.ListEnrollmentKeys(viewer, &api.ListEnrollmentKeysRequest{})
	if err != nil || len(list.GetKeys()) != 1 || list.GetKeys()[0].GetName() != "ansible" ||
		list.GetKeys()[0].GetMaxUses() != 2 || list.GetKeys()[0].GetUses() != 0 {
		t.Fatalf("list = %v, %v", list, err)
	}

	// A rule that has the key blocks the delete.
	rule, err := s.CreatePolicyRule(admin, &api.CreatePolicyRuleRequest{Rule: &api.PolicyRule{
		Keys: []string{"ansible"}, Action: api.PolicyAction_POLICY_ACTION_ALLOW,
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DeleteEnrollmentKey(admin, &api.DeleteEnrollmentKeyRequest{Name: "ansible"})
	wantCode(t, "delete of a key in use", err, codes.FailedPrecondition)
	if _, err = s.DeletePolicyRule(admin, &api.DeletePolicyRuleRequest{Id: rule.GetRule().GetId()}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DeleteEnrollmentKey(admin, &api.DeleteEnrollmentKeyRequest{Name: "ansible"}); err != nil {
		t.Errorf("delete: %v", err)
	}
	_, err = s.DeleteEnrollmentKey(admin, &api.DeleteEnrollmentKeyRequest{Name: "ansible"})
	wantCode(t, "second delete", err, codes.NotFound)
}

// TestAdminPolicy makes sure that a rule is checked, that the rules keep their order, that the
// defaults change, and that each change has an audit entry.
func TestAdminPolicy(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	ctx := t.Context()
	admin, viewer := withPrincipal(ctx, roleAdmin), withPrincipal(ctx, roleViewer)
	allow := api.PolicyAction_POLICY_ACTION_ALLOW

	var ids []int64
	var err error
	for _, c := range []string{"a", "b", "c"} {
		res, createErr := s.CreatePolicyRule(admin, &api.CreatePolicyRuleRequest{Rule: &api.PolicyRule{
			Names: []string{"*.EXAMPLE.com"}, Action: allow, Comment: c,
		}})
		if createErr != nil {
			t.Fatal(createErr)
		}
		ids = append(ids, res.GetRule().GetId())
	}
	if _, err = s.MovePolicyRule(admin, &api.MovePolicyRuleRequest{Id: ids[2], Up: true}); err != nil {
		t.Fatal(err)
	}
	upd := &api.PolicyRule{Id: ids[0], Hostnames: []string{"WEB*"}, Cidrs: []string{"10.1.2.3/8"}, Action: api.PolicyAction_POLICY_ACTION_DENY, Comment: "changed"}
	if _, err = s.UpdatePolicyRule(admin, &api.UpdatePolicyRuleRequest{Rule: upd}); err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdatePolicyRule(admin, &api.UpdatePolicyRuleRequest{Rule: &api.PolicyRule{Id: 999999, Action: allow}})
	wantCode(t, "update of a missing rule", err, codes.NotFound)
	_, err = s.MovePolicyRule(admin, &api.MovePolicyRuleRequest{Id: 999999})
	wantCode(t, "move of a missing rule", err, codes.NotFound)
	_, err = s.SetPolicyDefaults(admin, &api.SetPolicyDefaultsRequest{DefaultWithKey: allow})
	wantCode(t, "defaults without the second action", err, codes.InvalidArgument)
	if _, err = s.SetPolicyDefaults(admin, &api.SetPolicyDefaultsRequest{
		DefaultWithKey: allow, DefaultWithoutKey: api.PolicyAction_POLICY_ACTION_DENY,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetPolicy(viewer, &api.GetPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var comments []string
	for _, r := range got.GetRules() {
		comments = append(comments, r.GetComment())
	}
	if want := []string{"changed", "c", "b"}; !slices.Equal(comments, want) {
		t.Errorf("rules = %v, want %v", comments, want)
	}
	first := got.GetRules()[0]
	if first.GetHostnames()[0] != "web*" || first.GetCidrs()[0] != "10.0.0.0/8" || got.GetRules()[1].GetNames()[0] != "*.example.com" {
		t.Errorf("the values are not in the normal form: %v", got.GetRules())
	}
	if got.GetDefaultWithKey() != allow || got.GetDefaultWithoutKey() != api.PolicyAction_POLICY_ACTION_DENY {
		t.Errorf("defaults = %v, %v", got.GetDefaultWithKey(), got.GetDefaultWithoutKey())
	}

	assertAudit(t, db, map[string]int{
		"create_policy_rule": 3, "move_policy_rule": 1, "update_policy_rule": 1, "set_policy_defaults": 1,
	})
}

// assertAudit makes sure that the audit has exactly want actions, each with an actor and a detail.
func assertAudit(t *testing.T, db *sql.DB, want map[string]int) {
	t.Helper()
	actions, err := store.ListAdminActions(t.Context(), db, 50)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, a := range actions {
		counts[a.Action]++
		if a.Actor == "" || a.Detail == "" {
			t.Errorf("audit entry %+v has no actor or no detail", a)
		}
	}
	if len(counts) != len(want) {
		t.Errorf("audit actions = %v, want %v", counts, want)
	}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("audit %s = %d, want %d", k, counts[k], n)
		}
	}
}

// TestAdminPolicyValidation makes sure that the server refuses a rule that is not valid.
func TestAdminPolicyValidation(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	admin, viewer := withPrincipal(t.Context(), roleAdmin), withPrincipal(t.Context(), roleViewer)
	allow := api.PolicyAction_POLICY_ACTION_ALLOW
	for _, tt := range []struct {
		name string
		rule *api.PolicyRule
	}{
		{"no action", &api.PolicyRule{Names: []string{"a.example.com"}}},
		{"bad cidr", &api.PolicyRule{Cidrs: []string{"10.0.0.0"}, Action: allow}},
		{"bad name pattern", &api.PolicyRule{Names: []string{"a.**.example.com"}, Action: allow}},
		{"unknown key", &api.PolicyRule{Keys: []string{"nope"}, Action: allow}},
	} {
		_, err := s.CreatePolicyRule(admin, &api.CreatePolicyRuleRequest{Rule: tt.rule})
		wantCode(t, tt.name, err, codes.InvalidArgument)
	}
	_, err := s.CreatePolicyRule(viewer, &api.CreatePolicyRuleRequest{Rule: &api.PolicyRule{Action: allow}})
	wantCode(t, "create as viewer", err, codes.PermissionDenied)
}

// TestKeyNameReuse makes sure that a name of a deleted key stays closed while a machine has it, so
// that the machine does not get the rule of a new key, and that a rule cannot name a missing key.
func TestKeyNameReuse(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	s := newTestAdmin(db, slog.New(slog.DiscardHandler))
	ctx := t.Context()
	admin := withPrincipal(ctx, roleAdmin)
	rule := &api.PolicyRule{Keys: []string{"ansible"}, Action: api.PolicyAction_POLICY_ACTION_ALLOW}

	_, err := s.CreatePolicyRule(admin, &api.CreatePolicyRuleRequest{Rule: rule})
	wantCode(t, "rule for a missing key", err, codes.InvalidArgument)
	if _, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "ansible"}); err != nil {
		t.Fatal(err)
	}
	if _, err = store.EnrollMachine(ctx, db, store.Machine{
		ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}, EnrollmentKey: "ansible",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DeleteEnrollmentKey(admin, &api.DeleteEnrollmentKeyRequest{Name: "ansible"}); err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "ansible"})
	wantCode(t, "new key with the name of a machine", err, codes.FailedPrecondition)
	if m, lookupErr := store.LookupMachine(ctx, db, "m1"); lookupErr != nil || m.EnrollmentKey != "ansible" {
		t.Errorf("the machine key = %q, %v, want ansible", m.EnrollmentKey, lookupErr)
	}
	if _, err = s.DeleteMachine(admin, &api.DeleteMachineRequest{MachineId: "m1"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateEnrollmentKey(admin, &api.CreateEnrollmentKeyRequest{Name: "ansible"}); err != nil {
		t.Errorf("new key after the machine is gone: %v", err)
	}
}
