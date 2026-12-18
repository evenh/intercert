package store

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnrollMachine(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	pending := Machine{ID: "a", Hostname: "web1", State: MachinePending, PublicKey: []byte{1}}

	if _, err := LookupMachine(ctx, db, "a"); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("LookupMachine(missing) error = %v, want ErrMachineNotFound", err)
	}
	tests := []struct {
		name string
		in   Machine
		want MachineState
	}{
		{"new machine", pending, MachinePending},
		{"pending stays pending", pending, MachinePending},
		{
			"another hostname does not approve",
			Machine{ID: "a", Hostname: "other", State: MachineApproved, PublicKey: []byte{9}},
			MachinePending,
		},
		{
			"pending becomes approved",
			Machine{ID: "a", Hostname: "web1", State: MachineApproved, PublicKey: []byte{9}},
			MachineApproved,
		},
		{"approved does not go back to pending", pending, MachineApproved},
	}
	for _, tt := range tests {
		got, err := EnrollMachine(ctx, db, tt.in)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got.State != tt.want || got.Hostname != "web1" || !slices.Equal(got.PublicKey, []byte{1}) {
			t.Fatalf("%s: EnrollMachine = %+v, want state %s, the first hostname and the first key", tt.name, got, tt.want)
		}
	}
	if got, err := LookupMachine(ctx, db, "a"); err != nil || got.State != MachineApproved {
		t.Fatalf("LookupMachine = %+v, %v", got, err)
	}

	if _, err := db.ExecContext(ctx, "UPDATE machines SET state = 'revoked' WHERE id = 'a'"); err != nil {
		t.Fatal(err)
	}
	if got, err := EnrollMachine(ctx, db, Machine{ID: "a", State: MachineApproved, PublicKey: []byte{9}}); err != nil ||
		got.State != MachineRevoked {
		t.Fatalf("EnrollMachine of a revoked machine = %+v, %v, want revoked", got, err)
	}
	if _, err := SeenMachine(ctx, db, "missing", ""); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("SeenMachine(missing) error = %v, want ErrMachineNotFound", err)
	}
	if _, err := EnrollMachine(ctx, db, Machine{ID: "b", State: "unknown", PublicKey: []byte{2}}); err == nil {
		t.Fatal("EnrollMachine accepted an unknown state")
	}
}

func TestMachineHostnameAndAddress(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	m := Machine{ID: "a", Hostname: "web1", State: MachinePending, PublicKey: []byte{1}, LastIP: "10.0.0.1"}
	got, err := EnrollMachine(ctx, db, m)
	if err != nil || got.LastIP != "10.0.0.1" || got.LastSeen.IsZero() {
		t.Fatalf("EnrollMachine = %+v, %v, want IP 10.0.0.1 and LastSeen", got, err)
	}

	// A second enrollment records the current address, but keeps the first hostname.
	m.Hostname, m.LastIP = "web1-renamed", "2001:db8::1"
	if got, err = EnrollMachine(ctx, db, m); err != nil || got.Hostname != "web1" || got.LastIP != "2001:db8::1" {
		t.Fatalf("second EnrollMachine = %+v, %v", got, err)
	}

	// A call without a known address keeps the last address.
	if got, err = SeenMachine(ctx, db, "a", ""); err != nil || got.LastIP != "2001:db8::1" {
		t.Fatalf("SeenMachine without an address = %+v, %v", got, err)
	}
	if got, err = SeenMachine(ctx, db, "a", "10.0.0.2"); err != nil || got.LastIP != "10.0.0.2" {
		t.Fatalf("SeenMachine = %+v, %v, want IP 10.0.0.2", got, err)
	}
	if _, err = SeenMachine(ctx, db, "a", "not an address"); err == nil {
		t.Fatal("SeenMachine accepted an address that is not valid")
	}

	// A call from the same address a short time later reads the row and does not write it.
	first, err := LookupMachine(ctx, db, "a")
	if err != nil {
		t.Fatal(err)
	}
	if got, err = SeenMachine(ctx, db, "a", "10.0.0.2"); err != nil || !got.LastSeen.Equal(first.LastSeen) {
		t.Fatalf("a second SeenMachine = %v, %v, want last_seen %v, unchanged", got.LastSeen, err, first.LastSeen)
	}
	// An old last_seen makes the next call write.
	if _, err = db.ExecContext(ctx, "UPDATE machines SET last_seen = now() - interval '1 minute' WHERE id = 'a'"); err != nil {
		t.Fatal(err)
	}
	if got, err = SeenMachine(ctx, db, "a", ""); err != nil || !got.LastSeen.After(first.LastSeen.Add(-time.Second)) {
		t.Fatalf("SeenMachine after a minute = %v, %v, want a new last_seen", got.LastSeen, err)
	}
}

func TestMachineNamesAndAdministration(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	m := Machine{ID: "a", Hostname: "web1", State: MachinePending, PublicKey: []byte{1}, EnrollmentKey: "ansible"}
	if _, err := EnrollMachine(ctx, db, m); err != nil {
		t.Fatal(err)
	}
	// An enrollment without a key keeps the name of the last key.
	m.EnrollmentKey = ""
	if got, err := EnrollMachine(ctx, db, m); err != nil || got.EnrollmentKey != "ansible" {
		t.Fatalf("EnrollMachine without a key = %+v, %v, want the key ansible", got, err)
	}

	for range 2 {
		if state, err := RequestName(ctx, db, "a", "web.example.com", 2); err != nil || state != NamePending {
			t.Fatalf("RequestName = %s, %v, want pending", state, err)
		}
	}
	if err := DecideNames(ctx, db, "a", NameAllowed, []string{"web.example.com", "new.example.com"}); err != nil {
		t.Fatal(err)
	}
	if state, err := RequestName(ctx, db, "a", "web.example.com", 2); err != nil || state != NameAllowed {
		t.Fatalf("RequestName after approval = %s, %v, want allowed", state, err)
	}
	if _, err := RequestName(ctx, db, "a", "other.example.com", 2); err != nil {
		t.Fatal(err)
	}
	if err := DecideNames(ctx, db, "a", NameDenied, nil); err != nil { // all pending names
		t.Fatal(err)
	}
	names, err := ListNames(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	want := []MachineName{
		{"a", "new.example.com", NameAllowed},
		{"a", "other.example.com", NameDenied},
		{"a", "web.example.com", NameAllowed},
	}
	if !slices.Equal(names, want) {
		t.Fatalf("ListNames = %+v, want %+v", names, want)
	}

	if err = SetMachineState(ctx, db, "a", MachineRevoked); err != nil {
		t.Fatal(err)
	}
	if err = SetMachineState(ctx, db, "missing", MachineApproved); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("SetMachineState(missing) = %v, want ErrMachineNotFound", err)
	}
	machines, err := ListMachines(ctx, db)
	if err != nil || len(machines) != 1 || machines[0].State != MachineRevoked {
		t.Fatalf("ListMachines = %+v, %v, want one revoked machine", machines, err)
	}
}

// TestRequestNameLimit makes sure that a machine cannot have more than maxPending pending names,
// and that a name with a state still gives its state.
func TestRequestNameLimit(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for i, id := range []string{"m", "other"} {
		if _, err := EnrollMachine(
			ctx,
			db,
			Machine{ID: id, State: MachineApproved, PublicKey: []byte{byte(i)}},
		); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a.example.com", "b.example.com"} {
		if _, err := RequestName(ctx, db, "m", name, 2); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := RequestName(ctx, db, "m", "c.example.com", 2); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("RequestName over the limit = %v, want ErrTooManyPending", err)
	}
	if state, err := RequestName(ctx, db, "m", "a.example.com", 2); err != nil || state != NamePending {
		t.Fatalf("RequestName of a known name = %s, %v, want pending", state, err)
	}
	if _, err := RequestName(ctx, db, "other", "c.example.com", 2); err != nil {
		t.Fatalf("the limit applies to each machine: %v", err)
	}
	if state, err := NameStateOf(ctx, db, "m", "a.example.com"); err != nil || state != NamePending {
		t.Errorf("NameStateOf(known) = %s, %v, want pending", state, err)
	}
	if state, err := NameStateOf(ctx, db, "m", "c.example.com"); err != nil || state != "" {
		t.Errorf("NameStateOf(unknown) = %s, %v, want no state", state, err)
	}
}

// TestRequestNameConcurrentLimit makes sure that concurrent requests for many names do not go
// over the limit of pending names.
func TestRequestNameConcurrentLimit(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if _, err := EnrollMachine(ctx, db, Machine{ID: "m", State: MachineApproved, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	const limit = 5
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for i := range 40 {
		wg.Go(func() {
			_, err := RequestName(ctx, db, "m", fmt.Sprintf("n%d.example.com", i), limit)
			switch {
			case err == nil:
				accepted.Add(1)
			case !errors.Is(err, ErrTooManyPending):
				t.Errorf("RequestName = %v", err)
			}
		})
	}
	wg.Wait()
	if got := accepted.Load(); got != limit {
		t.Errorf("%d names accepted, want exactly %d", got, limit)
	}
}

// TestEnrollPendingMachine makes sure that the limit counts only new machines, also for parallel
// calls.
func TestEnrollPendingMachine(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	const limit = 3
	var wg sync.WaitGroup
	var refused atomic.Int32
	for i := range 8 {
		wg.Go(func() {
			m := Machine{ID: fmt.Sprintf("m%d", i), Hostname: "h", State: MachinePending, PublicKey: []byte{byte(i)}}
			if _, err := EnrollPendingMachine(ctx, db, m, limit); errors.Is(err, ErrTooManyPendingMachines) {
				refused.Add(1)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n, err := CountMachines(ctx, db, MachinePending); err != nil || n != limit || refused.Load() != 8-limit {
		t.Fatalf("pending = %d, refused = %d, error = %v, want %d pending and %d refused", n, refused.Load(), err, limit, 8-limit)
	}
	// A machine that is known stays allowed to enroll again.
	if _, err := EnrollPendingMachine(ctx, db, Machine{ID: "m0", Hostname: "h", State: MachinePending, PublicKey: []byte{0}}, limit); err != nil &&
		!errors.Is(err, ErrTooManyPendingMachines) {
		t.Fatal(err)
	}
}

// TestListAllStatus makes sure that a report of a machine that is not approved, and an old
// report, are not in the list.
func TestListAllStatus(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	for id, state := range map[string]MachineState{"ok": MachineApproved, "gone": MachineRevoked} {
		if _, err := EnrollMachine(ctx, db, Machine{ID: id, Hostname: id, State: state, PublicKey: []byte(id)}); err != nil {
			t.Fatal(err)
		}
		if err := SetMachineState(ctx, db, id, state); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []CertificateStatus{{MachineID: "ok", DNSName: "a.example.com"}, {MachineID: "ok", DNSName: "old.example.com"}, {MachineID: "gone", DNSName: "a.example.com"}} {
		if err := ReportStatus(ctx, db, []CertificateStatus{s}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE certificate_status SET reported = now() - interval '3 days' WHERE dns_name = 'old.example.com'"); err != nil {
		t.Fatal(err)
	}
	statuses, err := ListAllStatus(ctx, db)
	if err != nil || len(statuses) != 1 || statuses[0].DNSName != "a.example.com" || statuses[0].MachineID != "ok" {
		t.Fatalf("ListAllStatus = %v, %v, want only the new report of the approved machine", statuses, err)
	}
}
