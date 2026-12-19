//go:build !windows

package client

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCheckConfigFile makes sure that the client refuses a configuration file that other users
// can write.
func TestCheckConfigFile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode    os.FileMode
		wantErr bool
	}{
		{mode: 0o600},
		{mode: 0o640},
		{mode: 0o620, wantErr: true},
		{mode: 0o602, wantErr: true},
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		if err := CheckConfigFile(path); (err != nil) != tc.wantErr {
			t.Errorf("mode %o: CheckConfigFile = %v, want error %v", tc.mode, err, tc.wantErr)
		}
	}
}
