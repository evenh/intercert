//go:build !windows

package client

import (
	"os/exec"
	"syscall"
)

// killTree makes cmd run in its own process group. When the context of cmd ends, the client
// kills the whole group, so that a child of the hook cannot stay after the timeout.
func killTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
