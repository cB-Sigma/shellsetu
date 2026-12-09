//go:build !unix

package config

import "errors"

// mkfifo: this platform has no FIFOs.
func mkfifo(string) error { return errors.New("no mkfifo") }
