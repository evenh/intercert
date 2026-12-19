package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestReplicasShareState makes sure that two replicas on one database act as one server: a
// change on one is visible on the other, and concurrent changes on both keep a valid state.
func TestReplicasShareState(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	logger := slog.New(slog.DiscardHandler)
	a := newTestAdmin(db, logger)
	b := newTestAdmin(db, logger)
	admin := withPrincipal(ctx, roleAdmin)
	allow := api.PolicyAction_POLICY_ACTION_ALLOW

	// Rules that replica A adds appear on replica B at once.
	if _, err := a.CreatePolicyRule(admin, &api.CreatePolicyRuleRequest{Rule: &api.PolicyRule{Action: allow, Comment: "seed"}}); err != nil {
		t.Fatal(err)
	}
	got, err := b.GetPolicy(admin, &api.GetPolicyRequest{})
	if err != nil || len(got.GetRules()) != 1 {
		t.Fatalf("replica B policy = %v, %v, want the rule of replica A", got, err)
	}

	// Concurrent adds and moves on both replicas. The positions must stay one to n.
	var wg sync.WaitGroup
	for i := range 20 {
		s := []*AdminService{a, b}[i%2]
		wg.Go(func() {
			if _, addErr := s.CreatePolicyRule(admin, &api.CreatePolicyRuleRequest{Rule: &api.PolicyRule{Action: allow}}); addErr != nil {
				t.Errorf("add: %v", addErr)
			}
		})
	}
	wg.Wait()
	rules, err := store.ListPolicyRules(ctx, db)
	if err != nil || len(rules) != 21 {
		t.Fatalf("rules = %d, %v, want 21", len(rules), err)
	}
	for i := range 20 {
		s := []*AdminService{a, b}[i%2]
		id := rules[(i*7)%len(rules)].ID
		wg.Go(func() {
			if _, moveErr := s.MovePolicyRule(admin, &api.MovePolicyRuleRequest{Id: id, Up: i%3 == 0}); moveErr != nil {
				t.Errorf("move: %v", moveErr)
			}
		})
	}
	wg.Wait()
	assertPositions(t, db, 21)
}

// assertPositions makes sure that the rules have the positions 1 to n.
func assertPositions(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	ctx := t.Context()
	var err error
	var positions []int
	rows, err := db.QueryContext(ctx, "SELECT sort_order FROM policy_rules ORDER BY sort_order")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var p int
		if err = rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		positions = append(positions, p)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	for i, p := range positions {
		if p != i+1 {
			t.Fatalf("positions = %v, want 1 to 21 without a gap or a repeat", positions)
		}
	}
	if len(positions) != n {
		t.Fatalf("positions = %v, want %d", positions, n)
	}
}

// TestConcurrentForcedRenewal makes sure that when two replicas get the same forced renewal at
// once, only one renews.
func TestConcurrentForcedRenewal(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	var renews atomic.Int32
	cert := func(context.Context, string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}, nil
	}
	renew := func(context.Context, string) error { renews.Add(1); time.Sleep(50 * time.Millisecond); return nil }
	logger := slog.New(slog.DiscardHandler)
	a := NewAdminService(db, cert, localChecks(), renew, logger)
	b := NewAdminService(db, cert, localChecks(), renew, logger)
	admin := withPrincipal(t.Context(), roleAdmin)
	var wg sync.WaitGroup
	codesSeen := make(chan codes.Code, 2)
	for _, s := range []*AdminService{a, b} {
		wg.Go(func() {
			_, renewErr := s.RenewCertificate(admin, &api.RenewCertificateRequest{DnsName: "web.example.com"})
			codesSeen <- wantCodeOf(renewErr)
		})
	}
	wg.Wait()
	close(codesSeen)
	if got := slices.Sorted(func(yield func(codes.Code) bool) {
		for c := range codesSeen {
			if !yield(c) {
				return
			}
		}
	}); !slices.Equal(got, []codes.Code{codes.OK, codes.ResourceExhausted}) || renews.Load() != 1 {
		t.Errorf("concurrent renewals: codes = %v, renews = %d, want one OK, one ResourceExhausted, one renewal", got, renews.Load())
	}
	if _, err := b.RenewCertificate(admin, &api.RenewCertificateRequest{DnsName: "web.example.com"}); err == nil {
		t.Error("a second renewal on the other replica within the hour must fail")
	}
}

// TestFailedRenewalReleasesClaim makes sure that an administrator can try again after a
// failed forced renewal, on any replica.
func TestFailedRenewalReleasesClaim(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	cert := func(context.Context, string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}, nil
	}
	var fail atomic.Bool
	fail.Store(true)
	renew := func(context.Context, string) error {
		if fail.Load() {
			return context.DeadlineExceeded
		}
		return nil
	}
	a := NewAdminService(db, cert, localChecks(), renew, slog.New(slog.DiscardHandler))
	b := NewAdminService(db, cert, localChecks(), renew, slog.New(slog.DiscardHandler))
	admin := withPrincipal(t.Context(), roleAdmin)
	if _, err := a.RenewCertificate(admin, &api.RenewCertificateRequest{DnsName: "web.example.com"}); err == nil {
		t.Fatal("the first renewal must fail")
	}
	fail.Store(false)
	if _, err := b.RenewCertificate(admin, &api.RenewCertificateRequest{DnsName: "web.example.com"}); err != nil {
		t.Errorf("renewal after a failure = %v, want success", err)
	}
}

func wantCodeOf(err error) codes.Code { return status.Code(err) }
