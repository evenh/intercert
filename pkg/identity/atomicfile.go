package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to path with mode 0600. It creates the directory with mode 0700 if
// it is missing.
func WriteFileAtomic(path string, data []byte) error {
	return WriteFileAtomicPerm(path, data, 0o700, 0o600, -1)
}

// WriteFileAtomicPerm writes data to path with mode and the group gid. A gid of -1 keeps the
// group. It writes a temporary file in the same directory and renames it, so a reader never sees
// a partial file. It creates the directory with dirMode if it is missing.
func WriteFileAtomicPerm(path string, data []byte, dirMode, mode os.FileMode, gid int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	file, err := os.CreateTemp(dir, ".intercert-*") // CreateTemp uses mode 0600.
	if err != nil {
		return fmt.Errorf("create a temporary file in %s: %w", dir, err)
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Chmod(mode)
	}
	if writeErr == nil && gid >= 0 {
		writeErr = file.Chown(-1, gid)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err = errors.Join(writeErr, file.Close()); err == nil {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		_ = os.Remove(file.Name())
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
