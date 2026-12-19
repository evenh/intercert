package dnsprovider

import (
	"os"
	"testing"
)

func TestNew(t *testing.T) {
	// The tests change the environment, so they do not run in parallel.
	for _, name := range []string{"DO_AUTH_TOKEN", "GCP_PROJECT", "GOOGLE_CLOUD_PROJECT", "AWS_REGION"} {
		t.Setenv(name, "") // Restores the value at the end of the test.
		_ = os.Unsetenv(name)
	}
	if _, err := New("nope"); err == nil {
		t.Error("an unknown provider must be an error")
	}
	if p, err := New("route53"); err != nil || p == nil {
		t.Errorf("route53 = %v, %v, want a provider without any environment", p, err)
	}
	if _, err := New("clouddns"); err == nil {
		t.Error("clouddns without a project must be an error")
	}
	t.Setenv("GOOGLE_CLOUD_PROJECT", "my-project")
	if p, err := New("clouddns"); err != nil || p == nil {
		t.Errorf("clouddns with a project = %v, %v", p, err)
	}
	if p, err := New("digitalocean"); err == nil {
		t.Errorf("digitalocean without a token = %v, want an error", p)
	}
	t.Setenv("DO_AUTH_TOKEN", "")
	if p, err := New("digitalocean"); err == nil {
		t.Errorf("digitalocean with an empty token = %v, want an error", p)
	}
}
