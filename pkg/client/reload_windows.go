package client

import (
	"context"
	"log/slog"
	"os"
)

// notifyReload does nothing on Windows, which has no SIGHUP.
func notifyReload() (<-chan os.Signal, func()) { return nil, func() {} }

// reloadOnSignal does nothing on Windows. Restart the service for a reconcile now.
func reloadOnSignal(context.Context, <-chan os.Signal, *reconcileSchedule, *slog.Logger) {}
