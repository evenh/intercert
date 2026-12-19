//go:build windows

package client

import (
	"context"
	"os/exec"
	"strconv"
	"time"
)

// taskkillTimeout is the longest time that taskkill can take.
const taskkillTimeout = 10 * time.Second

// killTree makes the client kill the hook and all of its children when the context of cmd ends,
// so that a child of the hook cannot stay after the timeout.
// ponytail: taskkill finds the children by the parent process ID. A Job Object is exact, but it
// needs much more code.
func killTree(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		ctx, cancel := context.WithTimeout(context.Background(), taskkillTimeout)
		defer cancel()
		//nolint:gosec // The arguments are fixed, and the PID comes from the client.
		kill := exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
		if err := kill.Run(); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}
