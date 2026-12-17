package cmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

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
