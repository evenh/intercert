package cmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/config"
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

// TestValidateServerConfig makes sure that the server does not start without a domain allowlist,
// because an empty allowlist allows all names.
func TestValidateServerConfig(t *testing.T) {
	t.Parallel()
	c := config.ServerConfig{
		DatabaseURL: "postgres://db", EncryptionKeyFile: "key", Agree: true, Email: "ops@example.com",
		Hostname: "intercert.example.com", Domains: []string{"example.com"},
		IdentityLifetime: minIdentityLifetime, HistoryRetention: minHistoryRetention,
	}
	if err := validateServerConfig(&c); err != nil {
		t.Fatalf("validateServerConfig(valid) = %v, want no error", err)
	}
	c.Domains = nil
	if err := validateServerConfig(&c); err == nil || !strings.Contains(err.Error(), "--domains") {
		t.Errorf("validateServerConfig(no domains) = %v, want an error about --domains", err)
	}
}
