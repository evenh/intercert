//go:build windows

package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/viper"
	"golang.org/x/sys/windows/svc"

	"github.com/evenh/intercert/pkg/logging"
)

// runService runs run under the service control manager until the manager stops the service.
// The log goes to client.log in the storage directory, because a service has no console.
// ponytail: the log file does not rotate. Use a log collector that truncates it, or rotate it
// with a scheduled task.
func runService(ctx context.Context, storage string, run func(context.Context) error) error {
	if err := os.MkdirAll(storage, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", storage, err)
	}
	f, err := os.OpenFile(filepath.Join(storage, "client.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open the log file: %w", err)
	}
	defer f.Close()
	logger = logging.NewLogger(f, viper.GetBool("debug"))
	return svc.Run("intercert", &service{ctx: ctx, run: run})
}

// service is the handler for the service control manager.
type service struct {
	ctx context.Context //nolint:containedctx // svc.Handler.Execute has no ctx parameter.
	run func(context.Context) error
}

// Execute runs the client and stops it when the manager sends Stop or Shutdown.
func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				logger.Error("the client stopped", "error", err)
				return true, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd { //nolint:exhaustive // The service accepts only Stop and Shutdown.
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
			}
		}
	}
}
