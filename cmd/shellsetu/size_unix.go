//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// watchSize tells the session the terminal's new size each time it changes (SIGWINCH), until ctx ends.
func watchSize(ctx context.Context, size func() (int, int), resize func(cols, rows int)) {
	changed := make(chan os.Signal, 1)
	signal.Notify(changed, syscall.SIGWINCH)
	defer signal.Stop(changed)
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			resize(size())
		}
	}
}
