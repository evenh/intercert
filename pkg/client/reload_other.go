//go:build !windows

package client

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// notifyReload makes SIGHUP a signal that the process catches, and returns the channel of the
// signals and a function that stops it. Run calls it before the first slow step, so that a SIGHUP
// never stops the process.
func notifyReload() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	return signals, func() { signal.Stop(signals) }
}

// reloadOnSignal starts a reconcile now at each signal in signals, until ctx ends. It is the manual
// fail-safe: an operator can make the client ask the server again without a restart.
func reloadOnSignal(ctx context.Context, signals <-chan os.Signal, schedule *reconcileSchedule, logger *slog.Logger) {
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
