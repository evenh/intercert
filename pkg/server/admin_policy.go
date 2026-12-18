package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// maxRules is the largest number of policy rules. The server reads all rules at each decision.
const maxRules = 500

// keyNamePattern is a valid name of an enrollment key. The policy rules and the audit use it.
var keyNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ListEnrollmentKeys returns the enrollment keys. It does not return the hashes.
func (s *AdminService) ListEnrollmentKeys(ctx context.Context, _ *api.ListEnrollmentKeysRequest) (*api.ListEnrollmentKeysResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	keys, err := store.ListEnrollmentKeys(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.ListEnrollmentKeysResponse{}
	for _, k := range keys {
		res.Keys = append(res.Keys, toAPIKey(k))
	}
	return res, nil
}

// CreateEnrollmentKey makes a random enrollment key and stores its hash. The response has the
// key. The server does not keep it, so this is the only time that anyone can read it.
func (s *AdminService) CreateEnrollmentKey(ctx context.Context, req *api.CreateEnrollmentKeyRequest) (*api.CreateEnrollmentKeyResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.GetName())
	if !keyNamePattern.MatchString(name) {
		return nil, status.Error(codes.InvalidArgument, "the name must have 1 to 64 lowercase letters, digits, '.', '-' or '_'")
	}
	var expires time.Time
	if req.GetExpires() != 0 {
		if expires = time.Unix(req.GetExpires(), 0); !expires.After(time.Now()) {
			return nil, status.Error(codes.InvalidArgument, "the expiry time is in the past")
		}
	}
	secret, hash := identity.NewEnrollmentKey()
	k := store.EnrollmentKey{CreatedBy: p.actor()}
	k.Name, k.SHA256, k.Expires = name, hash, expires
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if addErr := store.AddEnrollmentKey(ctx, tx, k); addErr != nil {
			return addErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: "create_enrollment_key", Detail: "key " + name})
	})
	if errors.Is(err, store.ErrKeyExists) {
		return nil, status.Errorf(codes.AlreadyExists, "an enrollment key named %s exists", name)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	k.Created = time.Now()
	return &api.CreateEnrollmentKeyResponse{Key: toAPIKey(k), Secret: secret}, nil
}

// DeleteEnrollmentKey deletes an enrollment key. Machines that enrolled with it keep their
// identity. A key that a rule uses cannot be deleted.
func (s *AdminService) DeleteEnrollmentKey(ctx context.Context, req *api.DeleteEnrollmentKeyRequest) (*api.DeleteEnrollmentKeyResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	name := req.GetName()
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		used, useErr := store.KeyInUse(ctx, tx, name)
		if useErr != nil {
			return useErr
		}
		if used {
			return errKeyInUse
		}
		if delErr := store.DeleteEnrollmentKey(ctx, tx, name); delErr != nil {
			return delErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: "delete_enrollment_key", Detail: "key " + name})
	})
	switch {
	case errors.Is(err, errKeyInUse):
		return nil, status.Errorf(codes.FailedPrecondition, "a policy rule uses the key %s. Change the rule first", name)
	case errors.Is(err, store.ErrKeyNotFound):
		return nil, status.Errorf(codes.NotFound, "no enrollment key named %s", name)
	case err != nil:
		return nil, s.unavailable(ctx, err)
	}
	return &api.DeleteEnrollmentKeyResponse{}, nil
}

var errKeyInUse = errors.New("a policy rule uses the key")

// GetPolicy returns the rules in the order of evaluation and the two defaults.
func (s *AdminService) GetPolicy(ctx context.Context, _ *api.GetPolicyRequest) (*api.GetPolicyResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	rules, err := store.ListPolicyRules(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	withKey, withoutKey, err := store.PolicyDefaults(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.GetPolicyResponse{DefaultWithKey: toAPIAction(withKey), DefaultWithoutKey: toAPIAction(withoutKey)}
	for _, r := range rules {
		res.Rules = append(res.Rules, toAPIRule(r))
	}
	return res, nil
}

// CreatePolicyRule adds a rule at the end of the rules.
func (s *AdminService) CreatePolicyRule(ctx context.Context, req *api.CreatePolicyRuleRequest) (*api.CreatePolicyRuleResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	rule, err := s.validRule(ctx, req.GetRule())
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		var n int
		if countErr := tx.QueryRowContext(ctx, "SELECT count(*) FROM policy_rules").Scan(&n); countErr != nil {
			return fmt.Errorf("count the policy rules: %w", countErr)
		}
		if n >= maxRules {
			return errTooManyRules
		}
		id, addErr := store.AddPolicyRule(ctx, tx, rule)
		if addErr != nil {
			return addErr
		}
		rule.ID = id
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: "create_policy_rule", Detail: describeRule(rule)})
	})
	if errors.Is(err, errTooManyRules) {
		return nil, status.Errorf(codes.ResourceExhausted, "the policy can have at most %d rules", maxRules)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	s.reconcileNow(ctx, "") // A name can be allowed now. The machines ask again.
	return &api.CreatePolicyRuleResponse{Rule: toAPIRule(rule)}, nil
}

var errTooManyRules = errors.New("too many policy rules")

// UpdatePolicyRule replaces the fields of a rule. The rule keeps its place in the order.
func (s *AdminService) UpdatePolicyRule(ctx context.Context, req *api.UpdatePolicyRuleRequest) (*api.UpdatePolicyRuleResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	rule, err := s.validRule(ctx, req.GetRule())
	if err != nil {
		return nil, err
	}
	rule.ID = req.GetRule().GetId()
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if updErr := store.UpdatePolicyRule(ctx, tx, rule); updErr != nil {
			return updErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: "update_policy_rule", Detail: describeRule(rule)})
	})
	if errors.Is(err, store.ErrRuleNotFound) {
		return nil, status.Errorf(codes.NotFound, "no policy rule %d", rule.ID)
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	s.reconcileNow(ctx, "") // A name can be allowed now. The machines ask again.
	return &api.UpdatePolicyRuleResponse{Rule: toAPIRule(rule)}, nil
}

// DeletePolicyRule deletes a rule.
func (s *AdminService) DeletePolicyRule(ctx context.Context, req *api.DeletePolicyRuleRequest) (*api.DeletePolicyRuleResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if delErr := store.DeletePolicyRule(ctx, tx, req.GetId()); delErr != nil {
			return delErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: "delete_policy_rule", Detail: fmt.Sprintf("rule %d", req.GetId())})
	})
	if errors.Is(err, store.ErrRuleNotFound) {
		return nil, status.Errorf(codes.NotFound, "no policy rule %d", req.GetId())
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	s.reconcileNow(ctx, "") // A name can be allowed now. The machines ask again.
	return &api.DeletePolicyRuleResponse{}, nil
}

// MovePolicyRule moves a rule one place earlier or later in the order.
func (s *AdminService) MovePolicyRule(ctx context.Context, req *api.MovePolicyRuleRequest) (*api.MovePolicyRuleResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	direction := "down"
	if req.GetUp() {
		direction = "up"
	}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if moveErr := store.MovePolicyRule(ctx, tx, req.GetId(), req.GetUp()); moveErr != nil {
			return moveErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{Actor: p.actor(), Action: "move_policy_rule", Detail: fmt.Sprintf("rule %d %s", req.GetId(), direction)})
	})
	if errors.Is(err, store.ErrRuleNotFound) {
		return nil, status.Errorf(codes.NotFound, "no policy rule %d", req.GetId())
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	s.reconcileNow(ctx, "") // A name can be allowed now. The machines ask again.
	return &api.MovePolicyRuleResponse{}, nil
}

// SetPolicyDefaults sets the actions for the machines that no rule matches.
func (s *AdminService) SetPolicyDefaults(ctx context.Context, req *api.SetPolicyDefaultsRequest) (*api.SetPolicyDefaultsResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	withKey, err := fromAPIAction(req.GetDefaultWithKey())
	if err != nil {
		return nil, err
	}
	withoutKey, err := fromAPIAction(req.GetDefaultWithoutKey())
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if setErr := store.SetPolicyDefaults(ctx, tx, withKey, withoutKey); setErr != nil {
			return setErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{
			Actor: p.actor(), Action: "set_policy_defaults",
			Detail: fmt.Sprintf("with key %s, without key %s", withKey, withoutKey),
		})
	})
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	s.reconcileNow(ctx, "") // A name can be allowed now. The machines ask again.
	return &api.SetPolicyDefaultsResponse{}, nil
}

// validRule returns the rule of r, or an InvalidArgument error. Each key of the rule must exist.
func (s *AdminService) validRule(ctx context.Context, r *api.PolicyRule) (store.PolicyRule, error) {
	action, err := fromAPIAction(r.GetAction())
	if err != nil {
		return store.PolicyRule{}, err
	}
	rule, err := config.ParseRule(config.RuleSpec{
		Names: trimAll(r.GetNames()), Hostnames: trimAll(r.GetHostnames()), CIDRs: trimAll(r.GetCidrs()),
		Keys: trimAll(r.GetKeys()), Action: string(action),
	})
	if err != nil {
		return store.PolicyRule{}, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(r.GetComment()) > maxCommentLength {
		return store.PolicyRule{}, status.Errorf(codes.InvalidArgument, "the comment can have at most %d bytes", maxCommentLength)
	}
	if len(rule.Names)+len(rule.Hostnames)+len(rule.CIDRs)+len(rule.Keys) > maxRuleValues {
		return store.PolicyRule{}, status.Errorf(codes.InvalidArgument, "a rule can have at most %d values", maxRuleValues)
	}
	if len(rule.Keys) > 0 {
		keys, listErr := store.ListEnrollmentKeys(ctx, s.db)
		if listErr != nil {
			return store.PolicyRule{}, s.unavailable(ctx, listErr)
		}
		for _, k := range rule.Keys {
			if !slices.ContainsFunc(keys, func(e store.EnrollmentKey) bool { return e.Name == k }) {
				return store.PolicyRule{}, status.Errorf(codes.InvalidArgument, "the enrollment key %q does not exist", k)
			}
		}
	}
	return store.PolicyRule{Rule: rule, Comment: strings.TrimSpace(r.GetComment())}, nil
}

const (
	maxCommentLength = 200
	maxRuleValues    = 100
)

// trimAll returns the values without spaces around them and without empty values.
func trimAll(values []string) []string {
	var out []string
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// describeRule returns a short text of the rule for the audit.
func describeRule(r store.PolicyRule) string {
	parts := []string{fmt.Sprintf("rule %d: %s", r.ID, r.Rule.Action)}
	for _, f := range []struct {
		name   string
		values []string
	}{{sortByNames, r.Rule.Names}, {"hostnames", r.Rule.Hostnames}, {"keys", r.Rule.Keys}} {
		if len(f.values) > 0 {
			parts = append(parts, f.name+"="+strings.Join(f.values, ","))
		}
	}
	for _, c := range r.Rule.CIDRs {
		parts = append(parts, "cidr="+c.String())
	}
	return clip(strings.Join(parts, " "))
}

func toAPIKey(k store.EnrollmentKey) *api.EnrollmentKey {
	out := &api.EnrollmentKey{Name: k.Name, Created: k.Created.Unix(), CreatedBy: k.CreatedBy}
	if !k.Expires.IsZero() {
		out.Expires = k.Expires.Unix()
	}
	return out
}

func toAPIRule(r store.PolicyRule) *api.PolicyRule {
	out := &api.PolicyRule{
		Id: r.ID, Names: r.Rule.Names, Hostnames: r.Rule.Hostnames, Keys: r.Rule.Keys,
		Action: toAPIAction(r.Rule.Action), Comment: r.Comment,
	}
	for _, c := range r.Rule.CIDRs {
		out.Cidrs = append(out.Cidrs, c.String())
	}
	return out
}

func toAPIAction(a config.Action) api.PolicyAction {
	switch a {
	case config.ActionAllow:
		return api.PolicyAction_POLICY_ACTION_ALLOW
	case config.ActionManual:
		return api.PolicyAction_POLICY_ACTION_MANUAL
	case config.ActionDeny:
		return api.PolicyAction_POLICY_ACTION_DENY
	}
	return api.PolicyAction_POLICY_ACTION_UNSPECIFIED
}

func fromAPIAction(a api.PolicyAction) (config.Action, error) {
	switch a {
	case api.PolicyAction_POLICY_ACTION_ALLOW:
		return config.ActionAllow, nil
	case api.PolicyAction_POLICY_ACTION_MANUAL:
		return config.ActionManual, nil
	case api.PolicyAction_POLICY_ACTION_DENY:
		return config.ActionDeny, nil
	case api.PolicyAction_POLICY_ACTION_UNSPECIFIED:
	}
	return "", status.Error(codes.InvalidArgument, "the action must be allow, manual or deny")
}
