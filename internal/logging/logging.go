// Package logging configures structured JSON logging with log/slog.
package logging

import (
	"io"
	"log/slog"
)

// New returns a JSON logger writing to w at the given level. JSON lines are what the cluster's log collector parses.
func New(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}
