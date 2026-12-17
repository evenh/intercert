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
	k := EnrollmentKey{config.EnrollmentKey{Name: "ansible", SHA256: "aa", Expires: time.Now().Add(time.Hour)}, time.Time{}, "ada"}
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
	if err != nil || len(keys) != 1 || keys[0].Expires.IsZero() || keys[0].CreatedBy != "ada" {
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
		if _, err := AddPolicyRule(ctx, db, PolicyRule{Rule: config.Rule{Action: config.ActionAllow}, Comment: c}); err != nil {
			t.Fatal(err)
		}
	}
	rules, _ := ListPolicyRules(ctx, db)
	ids := []int64{rules[0].ID, rules[1].ID, rules[2].ID}
	move := func(id int64, up bool) {
		t.Helper()
		if err := InTx(ctx, db, func(tx *sql.Tx) error { return MovePolicyRule(ctx, tx, id, up) }); err != nil {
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

// TestSeedPolicy makes sure that the first call writes the policy and that later calls do not
// change what the administrators did.
func TestSeedPolicy(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	p := config.Policy{
		Keys:           []config.EnrollmentKey{{Name: "ansible", SHA256: "aa"}},
		Rules:          []config.Rule{{Keys: []string{"ansible"}, Action: config.ActionAllow}},
		DefaultWithKey: config.ActionAllow, DefaultWithoutKey: config.ActionDeny,
	}
	if seeded, err := SeedPolicy(ctx, db, p); err != nil || !seeded {
		t.Fatalf("first SeedPolicy = %t, %v, want true", seeded, err)
	}
	got, err := LoadPolicy(ctx, db)
	if err != nil || len(got.Keys) != 1 || len(got.Rules) != 1 ||
		got.DefaultWithKey != config.ActionAllow || got.DefaultWithoutKey != config.ActionDeny {
		t.Fatalf("LoadPolicy = %+v, %v", got, err)
	}
	if err = DeleteEnrollmentKey(ctx, db, "ansible"); err != nil {
		t.Fatal(err)
	}
	if seeded, seedErr := SeedPolicy(ctx, db, p); seedErr != nil || seeded {
		t.Errorf("second SeedPolicy = %t, %v, want false", seeded, seedErr)
	}
	if keys, _ := ListEnrollmentKeys(ctx, db); len(keys) != 0 {
		t.Errorf("the second SeedPolicy added %d keys back", len(keys))
	}
}
