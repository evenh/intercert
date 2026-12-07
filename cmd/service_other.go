//go:build !windows

package cmd

import (
	"context"
	"errors"
)

// runService returns an error, because only Windows has a service control manager. Use a
// systemd unit or launchd instead.
func runService(context.Context, string, func(context.Context) error) error {
	return errors.New("--service works only on Windows")
}
