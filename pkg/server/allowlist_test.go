package server

import (
	"log/slog"
	"testing"
)

func TestAllowlist(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		domains []string
		dnsName string
		wantErr string // empty means allowed
	}{
		{name: "base domain", domains: []string{"github.com", "evenh.net"}, dnsName: "evenh.net"},
		{name: "subdomain", domains: []string{"github.com", "evenh.net"}, dnsName: "foo.evenh.net"},
		{name: "nested subdomain", domains: []string{"github.com", "evenh.net"}, dnsName: "bar.foo.evenh.net"},
		{name: "wildcard", domains: []string{"github.com", "evenh.net"}, dnsName: "*.evenh.net"},
		{name: "second entry", domains: []string{"github.com", "evenh.net"}, dnsName: "github.com"},
		{name: "empty list allows all", domains: nil, dnsName: "google.com"},
		{name: "zone under a base domain", domains: []string{"corp.example.com"}, dnsName: "a.corp.example.com"},
		{name: "case and final dot", domains: []string{"Evenh.net."}, dnsName: "FOO.evenh.net."},
		{
			name: "suffix without a dot", domains: []string{"evenh.net"}, dnsName: "notevenh.net",
			wantErr: `"notevenh.net" is not in the domain allowlist`,
		},
		{
			name: "parent of the domain", domains: []string{"corp.example.com"}, dnsName: "example.com",
			wantErr: `"example.com" is not in the domain allowlist`,
		},
		{
			name: "no match", domains: []string{"github.com", "evenh.net"}, dnsName: "foo.bar.net",
			wantErr: `"foo.bar.net" is not in the domain allowlist`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := newAllowlist(tc.domains, slog.New(slog.DiscardHandler)).isDNSNameAllowed(tc.dnsName)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("isDNSNameAllowed(%q) = %v, want allowed", tc.dnsName, err)
			case tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr):
				t.Fatalf("isDNSNameAllowed(%q) = %v, want %q", tc.dnsName, err, tc.wantErr)
			}
		})
	}
}
