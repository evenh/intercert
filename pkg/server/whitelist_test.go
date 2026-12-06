package server

import (
	"log/slog"
	"testing"
)

func TestWhitelist(t *testing.T) {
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
		{
			name: "invalid top level", domains: []string{"irrelevant"}, dnsName: "bar",
			wantErr: "could not check whether bar is allowed",
		},
		{
			name: "no match", domains: []string{"github.com", "evenh.net"}, dnsName: "foo.com",
			wantErr: "foo.com did not match any entries in the whitelist",
		},
		{
			name: "no match nested", domains: []string{"github.com", "evenh.net"}, dnsName: "foo.bar.net",
			wantErr: "bar.net did not match any entries in the whitelist",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := newWhitelist(tc.domains, slog.New(slog.DiscardHandler)).isDNSNameAllowed(tc.dnsName)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("isDNSNameAllowed(%q) = %v, want allowed", tc.dnsName, err)
			case tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr):
				t.Fatalf("isDNSNameAllowed(%q) = %v, want %q", tc.dnsName, err, tc.wantErr)
			}
		})
	}
}
