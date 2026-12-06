package store

import (
	"errors"
	"slices"
	"testing"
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
			"pending becomes approved",
			Machine{ID: "a", Hostname: "other", State: MachineApproved, PublicKey: []byte{9}},
			MachineApproved,
		},
		{"approved does not go back to pending", pending, MachineApproved},
	}
	for _, tt := range tests {
		got, err := EnrollMachine(ctx, db, tt.in)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got.State != tt.want || got.Hostname != tt.in.Hostname || !slices.Equal(got.PublicKey, []byte{1}) {
			t.Fatalf(
				"%s: EnrollMachine = %+v, want state %s, the new hostname and the first key",
				tt.name,
				got,
				tt.want,
			)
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

	// A second enrollment records the current hostname.
	m.Hostname, m.LastIP = "web1-renamed", "2001:db8::1"
	if got, err = EnrollMachine(
		ctx,
		db,
		m,
	); err != nil || got.Hostname != "web1-renamed" ||
		got.LastIP != "2001:db8::1" {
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
}
