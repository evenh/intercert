package server

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"testing/synctest"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// allowAll returns a policy that allows all machines and names, without a database.
func allowAll() *policy {
	return &policy{
		DefaultWithoutKey: config.ActionAllow,
		allowlist:         newAllowlist(nil, slog.New(slog.DiscardHandler)),
	}
}

// withMachine returns ctx with the authenticated machine m.
func withMachine(ctx context.Context, m store.Machine) context.Context {
	return context.WithValue(ctx, machineKey{}, m)
}

func TestPolicyDecide(t *testing.T) {
	t.Parallel()
	p := &policy{
		Keys: []config.EnrollmentKey{{Name: "ansible"}, {Name: "lab"}},
		Rules: []config.Rule{
			{Names: []string{"**.pci.example.com"}, Action: config.ActionManual},
			{
				Names:  []string{"*.db.example.com"},
				Keys:   []string{"ansible"},
				CIDRs:  []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
				Action: config.ActionAllow,
			},
			{Names: []string{"*.db.example.com"}, Action: config.ActionDeny},
			{Hostnames: []string{"lab-*"}, Action: config.ActionDeny},
			{Keys: []string{"lab"}, Action: config.ActionManual},
			{Names: []string{"vault.example.com"}, Hostnames: []string{"web*"}, Action: config.ActionDeny},
		},
		DefaultWithKey:    config.ActionAllow,
		DefaultWithoutKey: config.ActionManual,
		allowlist:         newAllowlist([]string{"example.com"}, slog.New(slog.DiscardHandler)),
	}
	inside, outside := netip.MustParseAddr("10.20.1.2"), netip.MustParseAddr("192.0.2.1")
	tests := []struct {
		name string
		in   subject
		want config.Action
	}{
		{"not in the allowlist", subject{dnsName: "web.other.com", key: "ansible"}, config.ActionDeny},
		{"default with key", subject{dnsName: "web.example.com", key: "ansible"}, config.ActionAllow},
		{"default without key", subject{dnsName: "web.example.com"}, config.ActionManual},
		{"manual even with a key", subject{dnsName: "a.pci.example.com", key: "ansible"}, config.ActionManual},
		{"** matches nested labels", subject{dnsName: "a.b.pci.example.com", key: "ansible"}, config.ActionManual},
		{"** needs one label", subject{dnsName: "pci.example.com", key: "ansible"}, config.ActionAllow},
		{"* is one label", subject{dnsName: "a.b.db.example.com", key: "ansible", ip: outside}, config.ActionAllow},
		{"wildcard under **", subject{dnsName: "*.pci.example.com", key: "ansible"}, config.ActionManual},
		{"wildcard under **, nested", subject{dnsName: "*.a.pci.example.com", key: "ansible"}, config.ActionManual},
		{
			"wildcard matches * rule",
			subject{dnsName: "*.db.example.com", key: "ansible", ip: inside},
			config.ActionAllow,
		},
		{
			"later rules do not apply",
			subject{dnsName: "*.db.example.com", key: "ansible", ip: outside},
			config.ActionDeny,
		},
		{
			"wildcard with default",
			subject{dnsName: "*.example.com", key: "ansible", hostname: "app1"},
			config.ActionAllow,
		},
		{"wildcard covers a denied name", subject{
			dnsName: "*.example.com", key: "ansible", hostname: "web1",
		}, config.ActionDeny},
		{
			"denied name itself",
			subject{dnsName: "vault.example.com", key: "ansible", hostname: "web1"},
			config.ActionDeny,
		},
		{
			"other name for the same host",
			subject{dnsName: "www.example.com", key: "ansible", hostname: "web1"},
			config.ActionAllow,
		},
		{"case does not matter", subject{dnsName: "A.PCI.Example.com", key: "ansible"}, config.ActionManual},
		{"all fields match", subject{dnsName: "x.db.example.com", key: "ansible", ip: inside}, config.ActionAllow},
		{"IPv4 in IPv6 matches", subject{
			dnsName: "x.db.example.com", key: "ansible", ip: netip.AddrFrom16(inside.As16()),
		}, config.ActionAllow},
		{"CIDR does not match", subject{dnsName: "x.db.example.com", key: "ansible", ip: outside}, config.ActionDeny},
		{"no address", subject{dnsName: "x.db.example.com", key: "ansible"}, config.ActionDeny},
		{"key does not match", subject{dnsName: "x.db.example.com", key: "lab", ip: inside}, config.ActionDeny},
		{"hostname glob", subject{dnsName: "web.example.com", hostname: "lab-7", key: "ansible"}, config.ActionDeny},
		{"rule on key", subject{dnsName: "web.example.com", key: "lab"}, config.ActionManual},
		{"removed key counts as no key", subject{dnsName: "web.example.com", key: "old"}, config.ActionManual},
		{"machine: name rules do not apply", subject{key: "ansible"}, config.ActionAllow},
		{"machine: hostname rule applies", subject{hostname: "lab-1", key: "ansible"}, config.ActionDeny},
		{"machine without key", subject{hostname: "web1"}, config.ActionManual},
	}
	for _, tt := range tests {
		if got := p.decide(tt.in); got != tt.want {
			t.Errorf("%s: decide(%+v) = %s, want %s", tt.name, tt.in, got, tt.want)
		}
	}

	// No machine can get the certificate of the server, also not with a wildcard name.
	p.serverName = "intercert.example.com"
	for name, want := range map[string]config.Action{
		"intercert.example.com": config.ActionDeny,
		"INTERCERT.example.com": config.ActionDeny,
		"*.example.com":         config.ActionDeny,
		"www.example.com":       config.ActionAllow,
		"*.a.example.com":       config.ActionAllow,
	} {
		if got := p.decide(subject{dnsName: name, key: "ansible"}); got != want {
			t.Errorf("server name: decide(%s) = %s, want %s", name, got, want)
		}
	}
	p.serverName = ""

	if got := (&policy{allowlist: p.allowlist}).decide(subject{dnsName: "a.example.com", key: "x"}); got !=
		config.ActionManual {
		t.Errorf("empty defaults with an unknown key = %s, want manual", got)
	}
	p.Keys = append(p.Keys, config.EnrollmentKey{Name: "x"})
	if got := (&policy{Keys: p.Keys, allowlist: p.allowlist}).
		decide(subject{dnsName: "a.example.com", key: "x"}); got != config.ActionManual {
		t.Errorf("empty default with a key = %s, want manual", got)
	}
}

func TestMatchName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern, name string
		covers, want  bool
	}{
		{"*.example.com", "a.example.com", false, true},
		{"*.example.com", "a.b.example.com", false, false},
		{"*.example.com", "example.com", false, false},
		{"**.example.com", "a.b.example.com", false, true},
		{"**.example.com", "example.com", false, false},
		{"web-*.example.com", "web-1.example.com", false, true},
		{"web-*.example.com", "web-1.a.example.com", false, false},
		{"a.*.example.com", "a.b.example.com", false, true},
		{"example.com", "example.com", false, true},
		// The wildcard label matches only "*" or "**", unless covers is true.
		{"*.example.com", "*.example.com", false, true},
		{"**.example.com", "*.example.com", false, true},
		{"**.example.com", "*.a.example.com", false, true},
		{"web-*.example.com", "*.example.com", false, false},
		{"?.example.com", "*.example.com", false, false},
		{"vault.example.com", "*.example.com", false, false},
		{"vault.example.com", "*.example.com", true, true},
		{"web-*.example.com", "*.example.com", true, true},
		{"a.b.example.com", "*.example.com", true, false}, // The wildcard covers one label only.
		{"example.com", "*.example.com", true, false},     // The wildcard does not cover the apex.
		{"*.example.com", "", false, false},
	}
	for _, tt := range tests {
		if got := matchName(tt.pattern, tt.name, tt.covers); got != tt.want {
			t.Errorf("matchName(%q, %q, %v) = %v, want %v", tt.pattern, tt.name, tt.covers, got, tt.want)
		}
	}
}

// TestIssueCertAppliesPolicy makes sure that IssueCert refuses a name that the policy denies or
// that waits for an administrator, before it asks the ACME CA.
func TestIssueCertAppliesPolicy(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	m, err := store.EnrollMachine(ctx, db, store.Machine{
		ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &IssuerService{logger: slog.New(slog.DiscardHandler), policy: &policy{
		Rules: []config.Rule{
			{Names: []string{"*.denied.example.com"}, Action: config.ActionDeny},
		},
		allowlist: newAllowlist([]string{"example.com"}, slog.New(slog.DiscardHandler)),
		db:        db,
	}}
	issue := func(name string) codes.Code {
		_, issueErr := s.IssueCert(withMachine(ctx, m), &api.IssueCertRequest{DnsName: name})
		return status.Code(issueErr)
	}

	tests := []struct {
		name string
		want codes.Code
	}{
		{"", codes.InvalidArgument},
		{"a.*.example.com", codes.InvalidArgument},
		{"w*.example.com", codes.InvalidArgument},
		{"example", codes.InvalidArgument},
		{"a..example.com", codes.InvalidArgument},
		{"web.other.com", codes.PermissionDenied},
		{"a.denied.example.com", codes.PermissionDenied},
		{"web.example.com", codes.FailedPrecondition},
		{"web.example.com", codes.FailedPrecondition}, // A second request does not change the state.
	}
	for _, tt := range tests {
		if got := issue(tt.name); got != tt.want {
			t.Errorf("IssueCert(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
	if _, err = s.IssueCert(ctx, &api.IssueCertRequest{DnsName: "web.example.com"}); status.Code(err) !=
		codes.Unauthenticated {
		t.Errorf("IssueCert without a machine = %v, want Unauthenticated", err)
	}

	names, err := store.ListNames(ctx, db)
	if err != nil || len(names) != 1 || names[0].DNSName != "web.example.com" || names[0].State != store.NamePending {
		t.Fatalf("names = %+v, %v, want web.example.com pending", names, err)
	}
	if err = store.DecideNames(ctx, db, m.ID, store.NameDenied, []string{"web.example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := issue("WEB.example.com"); got != codes.PermissionDenied {
		t.Errorf("IssueCert of a name that an administrator denied = %v, want PermissionDenied", got)
	}
}

// TestApprovedAfterRevoke makes sure that the renewal stream sees a revoke that comes after the
// stream started.
func TestApprovedAfterRevoke(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	if _, err := store.EnrollMachine(ctx, db, store.Machine{
		ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1},
	}); err != nil {
		t.Fatal(err)
	}
	s := &IssuerService{db: db}
	if err := s.approved(ctx, "m1"); err != nil {
		t.Fatalf("approved before the revoke = %v", err)
	}
	if err := store.SetMachineState(ctx, db, "m1", store.MachineRevoked); err != nil {
		t.Fatal(err)
	}
	if err := s.approved(ctx, "m1"); status.Code(err) != codes.PermissionDenied {
		t.Errorf("approved after the revoke = %v, want PermissionDenied", err)
	}
	if err := s.approved(ctx, "none"); status.Code(err) != codes.PermissionDenied {
		t.Errorf("approved of an unknown machine = %v, want PermissionDenied", err)
	}
}

// TestRenewalStreamAppliesPolicy makes sure that a machine gets no renewal event for a name that
// the policy does not allow.
func TestRenewalStreamAppliesPolicy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := allowAll()
		p.Rules = []config.Rule{{Names: []string{"denied.example.com"}, Action: config.ActionDeny}}
		s := &IssuerService{renewals: &renewalSubscriptions{}, logger: slog.New(slog.DiscardHandler), policy: p}
		ctx, cancel := context.WithCancel(withMachine(t.Context(), store.Machine{ID: "m1"}))
		defer cancel()
		sent := make(chan string, 2)
		go func() {
			_ = s.OnCertificateRenewal(&api.OnCertificateRenewalRequest{
				DnsNames: []string{"denied.example.com", "allowed.example.com"},
			}, &testRenewalServer{ctx: ctx, sent: sent})
		}()
		synctest.Wait()
		for _, name := range []string{"denied.example.com", "allowed.example.com"} {
			data := map[string]any{"identifier": name, "renewal": true}
			if err := s.renewals.publish(ctx, "cert_obtained", data); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if len(sent) != 1 || <-sent != "allowed.example.com" {
			t.Fatal("the stream sent an event for a name that the policy denies")
		}
	})
}

// TestPolicyFromDatabase makes sure that a change of the rules in the database applies to the
// next decision, without a restart.
func TestPolicyFromDatabase(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	p := &policy{
		load: policyLoader(db), db: db,
		allowlist: newAllowlist(nil, slog.New(slog.DiscardHandler)),
	}
	m, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	state := func() store.NameState {
		t.Helper()
		s, authErr := p.authorize(ctx, m, "web.example.com", "")
		if authErr != nil {
			t.Fatal(authErr)
		}
		return s
	}
	if got := state(); got != store.NamePending {
		t.Fatalf("without a rule: state = %s, want pending", got)
	}
	id, err := store.AddPolicyRule(ctx, db, store.PolicyRule{Rule: config.Rule{Names: []string{"web.example.com"}, Action: config.ActionAllow}})
	if err != nil {
		t.Fatal(err)
	}
	if got := state(); got != store.NameAllowed {
		t.Errorf("with an allow rule: state = %s, want allowed", got)
	}
	if err = store.DeletePolicyRule(ctx, db, id); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != store.NamePending {
		t.Errorf("after the delete: state = %s, want pending", got)
	}
}
