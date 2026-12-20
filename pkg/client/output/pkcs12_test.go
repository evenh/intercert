package output

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPKCS12NeedsPassword makes sure that the pkcs12 output refuses a configuration without a
// password, because Java cannot use a key entry without one.
func TestPKCS12NeedsPassword(t *testing.T) {
	t.Parallel()
	empty := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, fields := range []map[string]any{
		{"path": "a.p12"},
		{"path": "a.p12", "password_file": empty},
	} {
		if _, err := New("pkcs12", fields); err == nil {
			t.Errorf("New(pkcs12, %v) = nil error", fields)
		}
	}
}

// TestPKCS12Keytool makes sure that Java reads the pkcs12 output as a keystore: one key entry with
// the alias "1" and the full chain. It runs keytool, so it skips if INTERCERT_TEST_KEYTOOL is empty.
func TestPKCS12Keytool(t *testing.T) {
	t.Parallel()
	if os.Getenv("INTERCERT_TEST_KEYTOOL") == "" {
		t.Skip("INTERCERT_TEST_KEYTOOL is empty")
	}
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "a.p12")
	o, err := New("pkcs12", map[string]any{"path": path, "password_file": pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = o.Write(testBundle(t)); err != nil {
		t.Fatal(err)
	}
	// keytool reads the password from the environment, so that it is not on the command line.
	cmd := exec.CommandContext(t.Context(), "keytool", "-list", "-v", "-storetype", "PKCS12",
		"-keystore", path, "-storepass:env", "STOREPASS")
	cmd.Env = append(os.Environ(), "STOREPASS=secret", "LC_ALL=C", "JAVA_TOOL_OPTIONS=-Duser.language=en")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("keytool: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Your keystore contains 1 entry",
		"Alias name: 1\n",
		"Entry type: PrivateKeyEntry",
		"Certificate chain length: 2",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("keytool output has no %q:\n%s", want, out)
		}
	}
}
