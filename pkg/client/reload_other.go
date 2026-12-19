//go:build !windows

package client

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// reloadOnSignal starts a reconcile now at each SIGHUP, until ctx ends. It is the manual
// fail-safe: an operator can make the client ask the server again without a restart.
func reloadOnSignal(ctx context.Context, schedule *reconcileSchedule, logger *slog.Logger) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			logger.InfoContext(ctx, "got SIGHUP")
			schedule.kick()
		}
	}
}

// kick asks for a reconcile now. Many kicks before the reconcile start make one.
func (r *reconcileSchedule) kick() {
	select {
	case r.kicks <- struct{}{}:
	default:
	}
}
