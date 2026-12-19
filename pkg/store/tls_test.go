package store

import "testing"

// TestUnverifiedTLS makes sure that only a connection to a host that is not local and without a
// verified server certificate gives a warning.
func TestUnverifiedTLS(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGSSLROOTCERT", "")
	for _, tc := range []struct {
		url, wantMode string
	}{
		{url: "postgres://u:secret@db.example.com/x?sslmode=disable", wantMode: "disable"},
		{url: "postgres://u@db.example.com/x?sslmode=allow", wantMode: "allow"},
		{url: "postgres://u@db.example.com/x", wantMode: "prefer"},
		{url: "postgres://u@db.example.com/x?sslmode=prefer", wantMode: "prefer"},
		{url: "postgres://u@db.example.com/x?sslmode=require", wantMode: "require"},
		{url: "postgres://u@db.example.com/x?sslmode=verify-ca"},
		{url: "postgres://u@db.example.com/x?sslmode=verify-full"},
		{url: "postgres://u@db.example.com/x?sslmode=require&sslrootcert=system"},
		{url: "postgres://u@10.0.0.5/x?sslmode=disable", wantMode: "disable"},
		{url: "postgres://u@localhost/x?sslmode=disable"},
		{url: "postgres://u@127.0.0.1:5432/x?sslmode=disable"},
		{url: "postgres://u@[::1]:5432/x?sslmode=require"},
		{url: "postgres://u@localhost,db.example.com/x?sslmode=disable", wantMode: "disable"},
		{url: "postgres:///x?host=/var/run/postgresql&sslmode=disable"},
		{url: "host=db.example.com user=u sslmode=require", wantMode: "require"},
		{url: "host=db.example.com user=u sslmode=verify-full"},
		{url: "host=/tmp user=u sslmode=disable"},
		{url: "not a valid url ="},
	} {
		mode, warn := UnverifiedTLS(tc.url)
		if mode != tc.wantMode || warn != (tc.wantMode != "") {
			t.Errorf("UnverifiedTLS(%q) = %q, %v, want %q", tc.url, mode, warn, tc.wantMode)
		}
	}
}
