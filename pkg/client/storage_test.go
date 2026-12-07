package client

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestMakeStorage makes sure that makeStorage refuses a directory that other users can write in.
func TestMakeStorage(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses the owner and the DACL")
	}
	dir := filepath.Join(t.TempDir(), "storage")
	if err := makeStorage(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := makeStorage(dir); err == nil {
		t.Fatal("makeStorage accepted a directory that all users can write in")
	}
}
