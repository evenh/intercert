package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/evenh/intercert/pkg/config"
)

// Errors of the policy tables.
var (
	ErrKeyExists    = errors.New("an enrollment key with this name or value exists")
	ErrKeyNotFound  = errors.New("enrollment key not found")
	ErrRuleNotFound = errors.New("policy rule not found")
)

// EnrollmentKey is an enrollment key with its metadata.
type EnrollmentKey struct {
	config.EnrollmentKey

	Created   time.Time
	CreatedBy string
}

// PolicyRule is a policy rule with its ID and a comment for the administrators.
type PolicyRule struct {
	ID      int64
	Rule    config.Rule
	Comment string
}

// Querier runs a query that returns one row. [*sql.DB] and [*sql.Tx] implement it.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ListEnrollmentKeys returns all enrollment keys, the oldest first.
func ListEnrollmentKeys(ctx context.Context, db *sql.DB) ([]EnrollmentKey, error) {
	rows, err := db.QueryContext(ctx, "SELECT name, sha256, expires, created, created_by FROM enrollment_keys ORDER BY created, name")
	if err != nil {
		return nil, fmt.Errorf("list the enrollment keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var keys []EnrollmentKey
	for rows.Next() {
		var k EnrollmentKey
		var expires sql.NullTime
		if err = rows.Scan(&k.Name, &k.SHA256, &expires, &k.Created, &k.CreatedBy); err != nil {
			return nil, fmt.Errorf("list the enrollment keys: %w", err)
		}
		k.Expires = expires.Time
		keys = append(keys, k)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the enrollment keys: %w", err)
	}
	return keys, nil
}

// AddEnrollmentKey adds k. If a key has the same name or the same hash, the error wraps
// ErrKeyExists.
func AddEnrollmentKey(ctx context.Context, db Execer, k EnrollmentKey) error {
	res, err := db.ExecContext(ctx, `
		INSERT INTO enrollment_keys (name, sha256, expires, created_by)
		VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
		k.Name, k.SHA256, nullTime(k.Expires), k.CreatedBy)
	if err != nil {
		return fmt.Errorf("add the enrollment key %s: %w", k.Name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("add the enrollment key %s: %w", k.Name, ErrKeyExists)
	}
	return nil
}

// DeleteEnrollmentKey deletes the key with the name. Machines that enrolled with it keep their
// identity. If there is no such key, the error wraps ErrKeyNotFound.
func DeleteEnrollmentKey(ctx context.Context, db Execer, name string) error {
	res, err := db.ExecContext(ctx, "DELETE FROM enrollment_keys WHERE name = $1", name)
	if err != nil {
		return fmt.Errorf("delete the enrollment key %s: %w", name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delete the enrollment key %s: %w", name, ErrKeyNotFound)
	}
	return nil
}

// KeyInUse reports whether a policy rule has the enrollment key in its keys.
func KeyInUse(ctx context.Context, db Querier, name string) (bool, error) {
	var used bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM policy_rules WHERE $1 = ANY (keys))", name).Scan(&used); err != nil {
		return false, fmt.Errorf("look for rules with the enrollment key %s: %w", name, err)
	}
	return used, nil
}

// ListPolicyRules returns the rules in the order of evaluation.
func ListPolicyRules(ctx context.Context, db *sql.DB) ([]PolicyRule, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, action,
			array_to_string(names, E'\x1f'), array_to_string(hostnames, E'\x1f'),
			array_to_string(cidrs, E'\x1f'), array_to_string(keys, E'\x1f'), comment
		FROM policy_rules ORDER BY position, id`)
	if err != nil {
		return nil, fmt.Errorf("list the policy rules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var rules []PolicyRule
	for rows.Next() {
		var r PolicyRule
		var names, hostnames, cidrs, keys string
		if err = rows.Scan(&r.ID, &r.Rule.Action, &names, &hostnames, &cidrs, &keys, &r.Comment); err != nil {
			return nil, fmt.Errorf("list the policy rules: %w", err)
		}
		r.Rule.Names, r.Rule.Hostnames, r.Rule.Keys = splitArray(names), splitArray(hostnames), splitArray(keys)
		for _, c := range splitArray(cidrs) {
			prefix, parseErr := netip.ParsePrefix(c)
			if parseErr != nil {
				return nil, fmt.Errorf("list the policy rules: the rule %d has the address range %q: %w", r.ID, c, parseErr)
			}
			r.Rule.CIDRs = append(r.Rule.CIDRs, prefix)
		}
		rules = append(rules, r)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the policy rules: %w", err)
	}
	return rules, nil
}

// AddPolicyRule adds r at the end of the rules and returns its ID.
func AddPolicyRule(ctx context.Context, db Querier, r PolicyRule) (int64, error) {
	if err := lockRules(ctx, db); err != nil {
		return 0, err
	}
	var id int64
	err := db.QueryRowContext(ctx, `
		INSERT INTO policy_rules (position, action, names, hostnames, cidrs, keys, comment)
		VALUES ((SELECT coalesce(max(position), 0) + 1 FROM policy_rules), $1, $2, $3, $4, $5, $6)
		RETURNING id`,
		string(r.Rule.Action), nonNil(r.Rule.Names), nonNil(r.Rule.Hostnames), cidrStrings(r.Rule.CIDRs),
		nonNil(r.Rule.Keys), r.Comment).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("add a policy rule: %w", err)
	}
	return id, nil
}

// UpdatePolicyRule replaces the fields of the rule r.ID. The position stays. If there is no such
// rule, the error wraps ErrRuleNotFound.
func UpdatePolicyRule(ctx context.Context, db Execer, r PolicyRule) error {
	res, err := db.ExecContext(ctx, `
		UPDATE policy_rules SET action = $2, names = $3, hostnames = $4, cidrs = $5, keys = $6, comment = $7
		WHERE id = $1`,
		r.ID, string(r.Rule.Action), nonNil(r.Rule.Names), nonNil(r.Rule.Hostnames), cidrStrings(r.Rule.CIDRs),
		nonNil(r.Rule.Keys), r.Comment)
	if err != nil {
		return fmt.Errorf("update the policy rule %d: %w", r.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("update the policy rule %d: %w", r.ID, ErrRuleNotFound)
	}
	return nil
}

// DeletePolicyRule deletes the rule. If there is no such rule, the error wraps ErrRuleNotFound.
func DeletePolicyRule(ctx context.Context, db Execer, id int64) error {
	res, err := db.ExecContext(ctx, "DELETE FROM policy_rules WHERE id = $1", id)
	if err != nil {
		return fmt.Errorf("delete the policy rule %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delete the policy rule %d: %w", id, ErrRuleNotFound)
	}
	return nil
}

// MovePolicyRule moves the rule one place up (earlier) or down (later). At the end of the list,
// it does nothing. If there is no such rule, the error wraps ErrRuleNotFound. The positions are
// unique, because AddPolicyRule gives the next number.
func MovePolicyRule(ctx context.Context, tx *sql.Tx, id int64, up bool) error {
	if err := lockRules(ctx, tx); err != nil {
		return err
	}
	cmpOp, order := ">", "ASC"
	if up {
		cmpOp, order = "<", "DESC"
	}
	var position int
	err := tx.QueryRowContext(ctx, "SELECT position FROM policy_rules WHERE id = $1 FOR UPDATE", id).Scan(&position)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("move the policy rule %d: %w", id, ErrRuleNotFound)
	}
	if err != nil {
		return fmt.Errorf("move the policy rule %d: %w", id, err)
	}
	var otherID int64
	var otherPosition int
	err = tx.QueryRowContext(ctx, "SELECT id, position FROM policy_rules WHERE position "+cmpOp+
		" $1 ORDER BY position "+order+" LIMIT 1 FOR UPDATE", position).Scan(&otherID, &otherPosition)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("move the policy rule %d: %w", id, err)
	}
	if _, err = tx.ExecContext(ctx, "UPDATE policy_rules SET position = CASE id WHEN $1 THEN $2::integer ELSE $3::integer END WHERE id IN ($1, $4)",
		id, otherPosition, position, otherID); err != nil {
		return fmt.Errorf("move the policy rule %d: %w", id, err)
	}
	return nil
}

// PolicyDefaults returns the actions for a machine with a key and without a key.
func PolicyDefaults(ctx context.Context, db Querier) (config.Action, config.Action, error) {
	var withKey, withoutKey config.Action
	err := db.QueryRowContext(ctx, "SELECT with_key, without_key FROM policy_defaults").Scan(&withKey, &withoutKey)
	if err != nil {
		return "", "", fmt.Errorf("read the policy defaults: %w", err)
	}
	return withKey, withoutKey, nil
}

// SetPolicyDefaults sets the actions for a machine with a key and without a key.
func SetPolicyDefaults(ctx context.Context, db Execer, withKey, withoutKey config.Action) error {
	if _, err := db.ExecContext(ctx, "UPDATE policy_defaults SET with_key = $1, without_key = $2", string(withKey), string(withoutKey)); err != nil {
		return fmt.Errorf("set the policy defaults: %w", err)
	}
	return nil
}

// LoadPolicy returns the policy that the database has now.
func LoadPolicy(ctx context.Context, db *sql.DB) (config.Policy, error) {
	keys, err := ListEnrollmentKeys(ctx, db)
	if err != nil {
		return config.Policy{}, err
	}
	rules, err := ListPolicyRules(ctx, db)
	if err != nil {
		return config.Policy{}, err
	}
	var p config.Policy
	if p.DefaultWithKey, p.DefaultWithoutKey, err = PolicyDefaults(ctx, db); err != nil {
		return config.Policy{}, err
	}
	for _, k := range keys {
		p.Keys = append(p.Keys, k.EnrollmentKey)
	}
	for _, r := range rules {
		p.Rules = append(p.Rules, r.Rule)
	}
	return p, nil
}

// SeedPolicy writes p to the database if no server did it before, and tells whether it did. It
// is the initial policy from the configuration file. After the first start, the administrators
// manage the policy and the server ignores the configuration file for it.
func SeedPolicy(ctx context.Context, db *sql.DB, p config.Policy) (bool, error) {
	seeded := false
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		var done bool
		if err := tx.QueryRowContext(ctx, "SELECT seeded FROM policy_defaults FOR UPDATE").Scan(&done); err != nil {
			return fmt.Errorf("read the policy seed: %w", err)
		}
		if done {
			return nil
		}
		for _, k := range p.Keys {
			if err := AddEnrollmentKey(ctx, tx, EnrollmentKey{EnrollmentKey: k, CreatedBy: "configuration"}); err != nil {
				return err
			}
		}
		for _, r := range p.Rules {
			if _, err := AddPolicyRule(ctx, tx, PolicyRule{Rule: r, Comment: "from the configuration file"}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE policy_defaults SET with_key = $1, without_key = $2, seeded = true",
			string(p.DefaultWithKey), string(p.DefaultWithoutKey)); err != nil {
			return fmt.Errorf("write the policy defaults: %w", err)
		}
		seeded = true
		return nil
	})
	return seeded, err
}

// splitArray returns the values of a text array that array_to_string joined with the unit
// separator. A value cannot have this character. An empty array gives nil.
func splitArray(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x1f")
}

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: !t.IsZero()} }

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func cidrStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

// lockRules takes a lock on the order of the rules until the end of the transaction, so that
// two replicas cannot add or move rules at the same time.
func lockRules(ctx context.Context, db Querier) error {
	var one int
	if err := db.QueryRowContext(ctx, "SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext('intercert.policy_rules'))) AS l").Scan(&one); err != nil {
		return fmt.Errorf("lock the policy rules: %w", err)
	}
	return nil
}
