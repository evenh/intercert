//go:build !windows

package client

import (
	"fmt"
	"os"
	"syscall"
)

// makeStorage makes the storage directory. Mode 0700 keeps other users out. If another user
// owns the directory, or other users can write in it, makeStorage returns an error. Such a
// user can put a key in the directory before the first start.
func makeStorage(dir string) error {
	if err := os.MkdirAll(dir, identityDirMode); err != nil {
		return fmt.Errorf("make the storage directory: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("read the storage directory: %w", err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("the storage directory %s has the owner %d: set the owner to the user of the client",
			dir, st.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("other users can write in the storage directory %s: remove their write access", dir)
	}
	return nil
}
