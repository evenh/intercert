package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/evenh/intercert/pkg/config"
)

// Errors of the policy tables.
var (
	ErrKeyExists    = errors.New("an enrollment key with this name or value exists")
	ErrKeyNotFound  = errors.New("enrollment key not found")
	ErrRuleNotFound = errors.New("policy rule not found")
	ErrKeyInUse     = errors.New("a policy rule uses the enrollment key")
	ErrKeyNameUsed  = errors.New("a machine still has the enrollment key name")
)

// EnrollmentKey is an enrollment key with its metadata.
type EnrollmentKey struct {
	config.EnrollmentKey

	MaxUses   int32 // The largest number of machines that the key can enroll. 0 means no limit.
	Uses      int32 // The number of machines that the key enrolled.
	Created   time.Time
	CreatedBy string
}

// PolicyRule is a policy rule with its ID and a comment for the administrators.
type PolicyRule struct {
	ID      int64
	Rule    config.Rule
	Comment string
}

// Querier runs a query. [*sql.DB] and [*sql.Tx] implement it.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ListEnrollmentKeys returns all enrollment keys, the oldest first.
func ListEnrollmentKeys(ctx context.Context, db Querier) ([]EnrollmentKey, error) {
	keys, err := queryAll(ctx, db, func(rows *sql.Rows) (EnrollmentKey, error) {
		var k EnrollmentKey
		var expires sql.NullTime
		var maxUses sql.NullInt32
		err := rows.Scan(&k.Name, &k.SHA256, &expires, &maxUses, &k.Uses, &k.Created, &k.CreatedBy)
		k.Expires, k.MaxUses = expires.Time, maxUses.Int32
		return k, err
	}, "SELECT key_name, sha256, expires, max_uses, uses, created, created_by FROM enrollment_keys ORDER BY created, key_name")
	if err != nil {
		return nil, fmt.Errorf("list the enrollment keys: %w", err)
	}
	return keys, nil
}

// AddEnrollmentKey adds k. If a key has the same name or the same hash, the error wraps
// ErrKeyExists. If a machine has the name from a deleted key, the error wraps ErrKeyNameUsed,
// because the machine would get the permissions of the new key. Call it in a transaction.
func AddEnrollmentKey(ctx context.Context, db interface {
	Querier
	Execer
}, k EnrollmentKey) error {
	var used bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM machines WHERE enrollment_key = $1)", k.Name).Scan(&used); err != nil {
		return fmt.Errorf("look for machines with the enrollment key name %s: %w", k.Name, err)
	}
	if used {
		return fmt.Errorf("add the enrollment key %s: %w", k.Name, ErrKeyNameUsed)
	}
	res, err := db.ExecContext(ctx, `
		INSERT INTO enrollment_keys (key_name, sha256, expires, max_uses, created_by)
		VALUES ($1, $2, $3, nullif($4, 0), $5) ON CONFLICT DO NOTHING`,
		k.Name, k.SHA256, nullTime(k.Expires), k.MaxUses, k.CreatedBy)
	if err != nil {
		return fmt.Errorf("add the enrollment key %s: %w", k.Name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("add the enrollment key %s: %w", k.Name, ErrKeyExists)
	}
	return nil
}

// ErrKeyUsedUp is the error of EnrollWithKey when the enrollment key cannot enroll one more
// machine. The key expired, it has no uses left, or it does not exist.
var ErrKeyUsedUp = errors.New("the enrollment key cannot enroll one more machine")

// EnrollWithKey does the same as EnrollMachine, or EnrollPendingMachine if m.State is pending.
// In the same transaction, it counts a use of the enrollment key m.EnrollmentKey if the machine
// is new or had another key. An enrollment of a machine that has this key already counts no use,
// so a repeated call is idempotent. If the key cannot enroll one more machine, the error wraps
// ErrKeyUsedUp and nothing changes. The lock on the row of the key makes the check and the count
// one step, also for parallel calls on other replicas.
func EnrollWithKey(ctx context.Context, db *sql.DB, m Machine, pendingLimit int) (Machine, error) {
	var stored Machine
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		isNew, err := useEnrollmentKey(ctx, tx, m)
		if err != nil {
			return err
		}
		if isNew && m.State == MachinePending {
			if err = checkPendingLimit(ctx, tx, pendingLimit); err != nil {
				return err
			}
		}
		stored, err = EnrollMachine(ctx, tx, m)
		return err
	})
	return stored, err
}

// useEnrollmentKey counts a use of the key m.EnrollmentKey if the machine m is new or had another
// key. It reports whether the machine is new.
func useEnrollmentKey(ctx context.Context, tx *sql.Tx, m Machine) (bool, error) {
	// Lock the key before the machine is read. A parallel enrollment of the same machine with
	// the key then sees the machine that the first enrollment added.
	var usable bool
	err := tx.QueryRowContext(ctx, `
		SELECT (max_uses IS NULL OR uses < max_uses) AND (expires IS NULL OR expires > now())
		FROM enrollment_keys WHERE key_name = $1 FOR UPDATE`, m.EnrollmentKey).Scan(&usable)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("enroll machine %s: the key %s does not exist: %w", m.ID, m.EnrollmentKey, ErrKeyUsedUp)
	}
	if err != nil {
		return false, fmt.Errorf("lock the enrollment key %s: %w", m.EnrollmentKey, err)
	}
	old, err := LookupMachine(ctx, tx, m.ID)
	isNew := errors.Is(err, ErrMachineNotFound)
	if err != nil && !isNew {
		return false, err
	}
	if !isNew && old.EnrollmentKey == m.EnrollmentKey {
		return false, nil
	}
	if !usable {
		return false, fmt.Errorf("enroll machine %s: the key %s expired or has no uses left: %w", m.ID, m.EnrollmentKey, ErrKeyUsedUp)
	}
	if _, err = tx.ExecContext(ctx, "UPDATE enrollment_keys SET uses = uses + 1 WHERE key_name = $1", m.EnrollmentKey); err != nil {
		return false, fmt.Errorf("count a use of the enrollment key %s: %w", m.EnrollmentKey, err)
	}
	return isNew, nil
}

// DeleteEnrollmentKey deletes the key with the name. Machines that enrolled with it keep their
// identity and the key name, so that their decisions do not change (see AddEnrollmentKey). If
// there is no such key, the error wraps ErrKeyNotFound. If a policy rule uses the key, the error
// wraps ErrKeyInUse. Call it in a transaction. The delete waits for a transaction that adds a rule
// with the key (LockEnrollmentKeys). The rule check comes after the delete, so that it sees the
// rule of that transaction.
func DeleteEnrollmentKey(ctx context.Context, db interface {
	Querier
	Execer
}, name string) error {
	res, err := db.ExecContext(ctx, "DELETE FROM enrollment_keys WHERE key_name = $1", name)
	if err != nil {
		return fmt.Errorf("delete the enrollment key %s: %w", name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delete the enrollment key %s: %w", name, ErrKeyNotFound)
	}
	used, err := keyInUse(ctx, db, name)
	if err != nil {
		return err
	}
	if used {
		return fmt.Errorf("delete the enrollment key %s: %w", name, ErrKeyInUse)
	}
	return nil
}

// LockEnrollmentKeys makes sure that each key in names exists, and keeps it from deletion until
// the end of the transaction. If a key is missing, the error wraps ErrKeyNotFound.
func LockEnrollmentKeys(ctx context.Context, tx *sql.Tx, names []string) error {
	if len(names) == 0 {
		return nil
	}
	found, err := queryAll(ctx, tx, scanString, "SELECT key_name FROM enrollment_keys WHERE key_name = ANY ($1) FOR SHARE", names)
	if err != nil {
		return fmt.Errorf("lock the enrollment keys: %w", err)
	}
	for _, n := range names {
		if !slices.Contains(found, n) {
			return fmt.Errorf("the enrollment key %q does not exist: %w", n, ErrKeyNotFound)
		}
	}
	return nil
}

// keyInUse reports whether a policy rule has the enrollment key in its keys.
func keyInUse(ctx context.Context, db Querier, name string) (bool, error) {
	var used bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM policy_rules WHERE $1 = ANY (key_names))", name).Scan(&used); err != nil {
		return false, fmt.Errorf("look for rules with the enrollment key %s: %w", name, err)
	}
	return used, nil
}

// ListPolicyRules returns the rules in the order of evaluation.
func ListPolicyRules(ctx context.Context, db Querier) ([]PolicyRule, error) {
	types := pgtype.NewMap()
	rules, err := queryAll(ctx, db, func(rows *sql.Rows) (PolicyRule, error) {
		var r PolicyRule
		var cidrs []string
		if err := rows.Scan(&r.ID, &r.Rule.Action, types.SQLScanner(&r.Rule.Names), types.SQLScanner(&r.Rule.Hostnames),
			types.SQLScanner(&cidrs), types.SQLScanner(&r.Rule.Keys), &r.Comment); err != nil {
			return r, err
		}
		for _, c := range cidrs {
			prefix, err := netip.ParsePrefix(c)
			if err != nil {
				return r, fmt.Errorf("the rule %d has the address range %q: %w", r.ID, c, err)
			}
			r.Rule.CIDRs = append(r.Rule.CIDRs, prefix)
		}
		return r, nil
	}, `
		SELECT id, decision, name_patterns, hostnames, cidrs, key_names, note
		FROM policy_rules ORDER BY sort_order, id`)
	if err != nil {
		return nil, fmt.Errorf("list the policy rules: %w", err)
	}
	return rules, nil
}

// MaxPolicyRules is the largest number of policy rules. The server reads all rules at each
// decision.
const MaxPolicyRules = 500

// ErrTooManyRules is the error of AddPolicyRule when the policy has MaxPolicyRules rules.
var ErrTooManyRules = errors.New("too many policy rules")

// AddPolicyRule adds r at the end of the rules and returns its ID. If the policy has
// MaxPolicyRules rules, it returns ErrTooManyRules. The count is after the lock, so parallel
// calls on all replicas cannot pass the limit.
func AddPolicyRule(ctx context.Context, tx *sql.Tx, r PolicyRule) (int64, error) {
	if err := lockRules(ctx, tx); err != nil {
		return 0, err
	}
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM policy_rules").Scan(&n); err != nil {
		return 0, fmt.Errorf("count the policy rules: %w", err)
	}
	if n >= MaxPolicyRules {
		return 0, ErrTooManyRules
	}
	var id int64
	err := tx.QueryRowContext(ctx, `
		INSERT INTO policy_rules (sort_order, decision, name_patterns, hostnames, cidrs, key_names, note)
		VALUES ((SELECT coalesce(max(sort_order), 0) + 1 FROM policy_rules), $1, $2, $3, $4, $5, $6)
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
		UPDATE policy_rules SET decision = $2, name_patterns = $3, hostnames = $4, cidrs = $5, key_names = $6, note = $7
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
// it does nothing and returns false. If there is no such rule, the error wraps ErrRuleNotFound. The positions are
// unique, because AddPolicyRule gives the next number.
func MovePolicyRule(ctx context.Context, tx *sql.Tx, id int64, up bool) (bool, error) {
	if err := lockRules(ctx, tx); err != nil {
		return false, err
	}
	cmpOp, order := ">", "ASC"
	if up {
		cmpOp, order = "<", "DESC"
	}
	var position int
	err := tx.QueryRowContext(ctx, "SELECT sort_order FROM policy_rules WHERE id = $1 FOR UPDATE", id).Scan(&position)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("move the policy rule %d: %w", id, ErrRuleNotFound)
	}
	if err != nil {
		return false, fmt.Errorf("move the policy rule %d: %w", id, err)
	}
	var otherID int64
	var otherPosition int
	err = tx.QueryRowContext(ctx, "SELECT id, sort_order FROM policy_rules WHERE sort_order "+cmpOp+
		" $1 ORDER BY sort_order "+order+" LIMIT 1 FOR UPDATE", position).Scan(&otherID, &otherPosition)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("move the policy rule %d: %w", id, err)
	}
	if _, err = tx.ExecContext(ctx, "UPDATE policy_rules SET sort_order = CASE id WHEN $1 THEN $2::integer ELSE $3::integer END WHERE id IN ($1, $4)",
		id, otherPosition, position, otherID); err != nil {
		return false, fmt.Errorf("move the policy rule %d: %w", id, err)
	}
	return true, nil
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

// LoadPolicy returns the policy that the database has now. It reads the keys, the rules and the
// defaults in one snapshot, so that each rule agrees with the key list.
func LoadPolicy(ctx context.Context, db *sql.DB) (config.Policy, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return config.Policy{}, fmt.Errorf("begin a transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // The transaction only reads.
	keys, err := ListEnrollmentKeys(ctx, tx)
	if err != nil {
		return config.Policy{}, err
	}
	rules, err := ListPolicyRules(ctx, tx)
	if err != nil {
		return config.Policy{}, err
	}
	var p config.Policy
	if p.DefaultWithKey, p.DefaultWithoutKey, err = PolicyDefaults(ctx, tx); err != nil {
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
func lockRules(ctx context.Context, tx *sql.Tx) error {
	return xactLock(ctx, tx, "intercert.policy_rules")
}
