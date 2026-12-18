package client

import (
	"context"
	"log/slog"
)

// reloadOnSignal does nothing on Windows, which has no SIGHUP. Restart the service for a
// reconcile now.
func reloadOnSignal(context.Context, *reconcileSchedule, *slog.Logger) {}
