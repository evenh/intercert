package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/evenh/intercert/pkg/config"
)

func ruleNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rules, err := ListPolicyRules(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.Comment)
	}
	return got
}

// TestEnrollmentKeys makes sure that a name and a hash are unique, and that a delete needs a key.
func TestEnrollmentKeys(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	k := EnrollmentKey{Name: "ansible", SHA256: "aa", Expires: time.Now().Add(time.Hour), MaxUses: 3, CreatedBy: "ada"}
	if err := AddEnrollmentKey(ctx, db, k); err != nil {
		t.Fatal(err)
	}
	if err := AddEnrollmentKey(ctx, db, k); !errors.Is(err, ErrKeyExists) {
		t.Errorf("a second key with the same name: error = %v, want ErrKeyExists", err)
	}
	other := k
	other.Name = "other"
	if err := AddEnrollmentKey(ctx, db, other); !errors.Is(err, ErrKeyExists) {
		t.Errorf("a second key with the same hash: error = %v, want ErrKeyExists", err)
	}
	keys, err := ListEnrollmentKeys(ctx, db)
	if err != nil || len(keys) != 1 || keys[0].Expires.IsZero() || keys[0].CreatedBy != "ada" ||
		keys[0].MaxUses != 3 || keys[0].Uses != 0 {
		t.Fatalf("ListEnrollmentKeys = %+v, %v", keys, err)
	}
	if err = DeleteEnrollmentKey(ctx, db, "ansible"); err != nil {
		t.Fatal(err)
	}
	if err = DeleteEnrollmentKey(ctx, db, "ansible"); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("delete of a missing key: error = %v, want ErrKeyNotFound", err)
	}
}

// TestPolicyRules makes sure that rules keep their order, that a move changes it, and that all
// fields of a rule are stored.
func TestPolicyRules(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for _, c := range []string{"a", "b", "c"} {
		if err := InTx(ctx, db, func(tx *sql.Tx) error {
			_, err := AddPolicyRule(ctx, tx, PolicyRule{Rule: config.Rule{Action: config.ActionAllow}, Comment: c})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	rules, _ := ListPolicyRules(ctx, db)
	ids := []int64{rules[0].ID, rules[1].ID, rules[2].ID}
	move := func(id int64, up bool) {
		t.Helper()
		if err := InTx(ctx, db, func(tx *sql.Tx) error { _, moveErr := MovePolicyRule(ctx, tx, id, up); return moveErr }); err != nil {
			t.Fatal(err)
		}
	}
	move(ids[2], true)  // c before b
	move(ids[0], false) // a after the new second
	move(ids[0], false) // a at the end
	move(ids[0], false) // the end: nothing changes
	if got, want := ruleNames(t, db), []string{"c", "b", "a"}; !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	full := PolicyRule{ID: ids[1], Comment: "full", Rule: config.Rule{
		Action: config.ActionDeny, Names: []string{"*.example.com"}, Hostnames: []string{"web*"},
		CIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Keys: []string{"ansible"},
	}}
	if err := UpdatePolicyRule(ctx, db, full); err != nil {
		t.Fatal(err)
	}
	rules, _ = ListPolicyRules(ctx, db)
	if got := rules[1]; got.ID != full.ID || got.Comment != "full" || got.Rule.Action != config.ActionDeny ||
		!slices.Equal(got.Rule.Names, full.Rule.Names) || !slices.Equal(got.Rule.Hostnames, full.Rule.Hostnames) ||
		!slices.Equal(got.Rule.CIDRs, full.Rule.CIDRs) || !slices.Equal(got.Rule.Keys, full.Rule.Keys) {
		t.Errorf("stored rule = %+v, want %+v", got, full)
	}
	if err := DeletePolicyRule(ctx, db, ids[1]); err != nil {
		t.Fatal(err)
	}
	if err := DeletePolicyRule(ctx, db, ids[1]); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("delete of a missing rule: error = %v, want ErrRuleNotFound", err)
	}
	if err := UpdatePolicyRule(ctx, db, full); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("update of a missing rule: error = %v, want ErrRuleNotFound", err)
	}
}

// TestDeleteEnrollmentKeyKeepsMachines makes sure that a machine keeps the name of a deleted key,
// so that its decisions do not change, and that a new key cannot take the name while a machine has it.
func TestDeleteEnrollmentKeyKeepsMachines(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if err := AddEnrollmentKey(ctx, db, EnrollmentKey{Name: "ansible", SHA256: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := EnrollMachine(ctx, db, Machine{ID: "m1", Hostname: "m1", State: MachineApproved, PublicKey: []byte{1}, EnrollmentKey: "ansible"}); err != nil {
		t.Fatal(err)
	}
	if err := DeleteEnrollmentKey(ctx, db, "ansible"); err != nil {
		t.Fatal(err)
	}
	if m, err := LookupMachine(ctx, db, "m1"); err != nil || m.EnrollmentKey != "ansible" {
		t.Errorf("machine: key = %q, %v, want ansible", m.EnrollmentKey, err)
	}
	if err := AddEnrollmentKey(ctx, db, EnrollmentKey{Name: "ansible", SHA256: "b"}); !errors.Is(err, ErrKeyNameUsed) {
		t.Errorf("add of a key with the name of a machine: error = %v, want ErrKeyNameUsed", err)
	}
	if err := DeleteMachine(ctx, db, "m1"); err != nil {
		t.Fatal(err)
	}
	if err := AddEnrollmentKey(ctx, db, EnrollmentKey{Name: "ansible", SHA256: "b"}); err != nil {
		t.Errorf("add after the machine is gone: %v", err)
	}
}

// TestRuleAndKeyDeleteSerialize makes sure that a rule cannot get a key that a parallel delete
// removes, and that a delete cannot remove a key of a rule that is not committed yet.
func TestRuleAndKeyDeleteSerialize(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	rule := PolicyRule{Rule: config.Rule{Keys: []string{"ansible"}, Action: config.ActionAllow}}
	err := InTx(ctx, db, func(tx *sql.Tx) error { return LockEnrollmentKeys(ctx, tx, rule.Rule.Keys) })
	if !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("LockEnrollmentKeys without the key: error = %v, want ErrKeyNotFound", err)
	}
	if err = AddEnrollmentKey(ctx, db, EnrollmentKey{Name: "ansible", SHA256: "aa"}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = LockEnrollmentKeys(ctx, tx, rule.Rule.Keys); err != nil {
		t.Fatal(err)
	}
	if _, err = AddPolicyRule(ctx, tx, rule); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	go func() {
		deleted <- InTx(ctx, db, func(tx2 *sql.Tx) error {
			return DeleteEnrollmentKey(ctx, tx2, "ansible")
		})
	}()
	select {
	case err = <-deleted:
		t.Fatalf("the delete did not wait for the rule: %v", err)
	case <-time.After(300 * time.Millisecond): // The delete waits for a lock in the database, so a real wait is necessary.
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = <-deleted; !errors.Is(err, ErrKeyInUse) {
		t.Errorf("delete after the rule: error = %v, want ErrKeyInUse", err)
	}
}
