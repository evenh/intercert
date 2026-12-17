package config

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParseRule(t *testing.T) {
	t.Parallel()
	rule := func(action string, names, cidrs []string) RuleSpec {
		return RuleSpec{Action: action, Names: names, CIDRs: cidrs}
	}
	tests := []struct {
		name    string
		in      RuleSpec
		wantErr bool
	}{
		{"valid", rule("Allow", []string{"*.DB.example.com"}, []string{"10.20.1.0/16"}), false},
		{"no action", rule("", nil, nil), true},
		{"unknown action", rule("approve", nil, nil), true},
		{"bad glob", rule("deny", []string{"[a-"}, nil), true},
		{"** first", rule("deny", []string{"**.pci.example.com"}, nil), false},
		{"** inside", rule("deny", []string{"a.**.example.com"}, nil), true},
		{"** in a label", rule("deny", []string{"a**.example.com"}, nil), true},
		{"empty label", rule("deny", []string{"a..example.com"}, nil), true},
		{"bad CIDR", rule("deny", nil, []string{"10.0.0.0/33"}), true},
	}
	for _, tt := range tests {
		got, err := ParseRule(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: ParseRule error = %v, want error %v", tt.name, err, tt.wantErr)
		}
		if tt.name == "valid" && (got.Action != ActionAllow ||
			!slices.Equal(got.Names, []string{"*.db.example.com"}) ||
			got.CIDRs[0] != netip.MustParsePrefix("10.20.0.0/16")) {
			t.Errorf("ParseRule = %+v, want lowercase action and globs, and a masked CIDR", got)
		}
	}
}
