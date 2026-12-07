package cmd

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"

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

// TestOIDCConfig makes sure that the keys of server.oidc come from the file and from the
// environment, and that an unknown key is an error.
func TestOIDCConfig(t *testing.T) {
	t.Cleanup(viper.Reset)
	viper.Reset()
	readEnv()
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(strings.NewReader(
		"server:\n  oidc:\n    issuer: https://issuer.example\n    admin-roles: [intercert.admin]\n",
	)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INTERCERT_SERVER_OIDC_CLIENT_ID", "app-id")
	c, err := oidcConfig()
	if err != nil || c.Issuer != "https://issuer.example" || c.ClientID != "app-id" ||
		!slices.Equal(c.AdminRoles, []string{"intercert.admin"}) {
		t.Fatalf("oidcConfig = %+v, %v, want the file and the environment", c, err)
	}
	viper.Set("server.oidc.unknown", "x")
	if _, err = oidcConfig(); err == nil {
		t.Error("oidcConfig with an unknown key gave no error")
	}
}
