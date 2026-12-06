package cmd

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/evenh/intercert/pkg/config"
)

func TestPolicyRule(t *testing.T) {
	t.Parallel()
	keys := []config.EnrollmentKey{{Name: "ansible"}}
	rule := func(action string, names, cidrs, ruleKeys []string) rawRule {
		var r rawRule
		r.Action, r.Match.Names, r.Match.CIDRs, r.Match.Keys = action, names, cidrs, ruleKeys
		return r
	}
	tests := []struct {
		name    string
		in      rawRule
		wantErr bool
	}{
		{"valid", rule("Allow", []string{"*.DB.example.com"}, []string{"10.20.1.0/16"}, []string{"ansible"}), false},
		{"no action", rule("", nil, nil, nil), true},
		{"unknown action", rule("approve", nil, nil, nil), true},
		{"bad glob", rule("deny", []string{"[a-"}, nil, nil), true},
		{"** first", rule("deny", []string{"**.pci.example.com"}, nil, nil), false},
		{"** inside", rule("deny", []string{"a.**.example.com"}, nil, nil), true},
		{"** in a label", rule("deny", []string{"a**.example.com"}, nil, nil), true},
		{"empty label", rule("deny", []string{"a..example.com"}, nil, nil), true},
		{"bad CIDR", rule("deny", nil, []string{"10.0.0.0/33"}, nil), true},
		{"unknown key", rule("deny", nil, nil, []string{"other"}), true},
	}
	for _, tt := range tests {
		got, err := policyRule(tt.in, keys)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: policyRule error = %v, want error %v", tt.name, err, tt.wantErr)
		}
		if tt.name == "valid" && (got.Action != config.ActionAllow ||
			!slices.Equal(got.Names, []string{"*.db.example.com"}) ||
			got.CIDRs[0] != netip.MustParsePrefix("10.20.0.0/16")) {
			t.Errorf("policyRule = %+v, want lowercase action and globs, and a masked CIDR", got)
		}
	}
}
