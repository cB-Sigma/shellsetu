//go:build !unix

package main

import (
	"context"
	"time"
)

// watchSize tells the session the terminal's new size when it changes, until ctx ends. Without SIGWINCH (Windows)
// the size is looked at twice a second.
func watchSize(ctx context.Context, size func() (int, int), resize func(cols, rows int)) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	lastCols, lastRows := size()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if cols, rows := size(); cols != lastCols || rows != lastRows {
				lastCols, lastRows = cols, rows
				resize(cols, rows)
			}
		}
	}
}
