package logging

import (
	"io"
	"log/slog"
)

// NewLogger returns a JSON logger that writes to w.
func NewLogger(w io.Writer, isDebug bool) *slog.Logger {
	level := slog.LevelInfo
	if isDebug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}
