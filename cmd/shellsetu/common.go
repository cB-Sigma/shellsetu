package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"

	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
)

// serverFlag adds --server to a command.
func serverFlag(flags *flag.FlagSet) *string {
	return flags.String("server", "", "the ShellSetu server, e.g. https://ssh.example.com (default: SHELLSETU_SERVER, else the last one signed in to)")
}

// preferences is what shellsetu remembers that is not secret: the server signed in to last.
type preferences struct {
	Server string `json:"server"`
}

const preferencesFile = "config.json"

// configDir is shellsetu's configuration directory.
func configDir() (string, error) { return signin.ConfigDir() }

// chooseServer is the server a command works with: --server, SHELLSETU_SERVER, or the one signed in to last.
func chooseServer(given string) (string, error) {
	for _, candidate := range []string{given, os.Getenv("SHELLSETU_SERVER")} {
		if candidate != "" {
			parsed, err := relayclient.ParseServer(candidate)
			if err != nil {
				return "", err
			}
			return relayclient.Name(parsed), nil
		}
	}
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	var saved preferences
	if text, err := os.ReadFile(filepath.Join(dir, preferencesFile)); err == nil && json.Unmarshal(text, &saved) == nil && saved.Server != "" {
		return saved.Server, nil
	}
	return "", errors.New("no server given: use --server https://ssh.example.com (or set SHELLSETU_SERVER)")
}

// rememberServer keeps server as the one later commands use by default.
func rememberServer(dir, server string) error {
	text, err := json.MarshalIndent(preferences{Server: server}, "", "  ")
	if err != nil {
		return err
	}
	return signin.WritePrivate(filepath.Join(dir, preferencesFile), append(text, '\n'))
}

// openAccount opens the person's account at the server, as kind.
func openAccount(ctx context.Context, server, kind string) (*remote.Account, error) {
	dir, err := configDir()
	if err != nil {
		return nil, err
	}
	return remote.Open(ctx, remote.Options{Server: server, Dir: dir, Store: signin.NewStore(dir), Kind: kind, UserAgent: userAgent()})
}
