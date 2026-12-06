package mesh

import (
	"errors"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// What the gates make of their per-target and per-session answers: nil allows, a *accessService.Refused refuses, and
// anything else is no answer.

// keepAllowed is the host list from one answer per target: the allowed ones, in their order. A refusal leaves its
// target out; any other error refuses the whole list, never shown partial.
func keepAllowed(ts []Target, answers []error) ([]Target, error) {
	kept := make([]Target, 0, len(ts))
	for i, err := range answers {
		var no *accessapi.Refused
		switch {
		case err == nil:
			kept = append(kept, ts[i])
		case !errors.As(err, &no):
			return nil, err
		}
	}
	return kept, nil
}

// resultOf is a recheck's result from one answer per session: each session allowed, cut, or left unanswered on its
// own; Err is the first reason a session was left unanswered, or a later one that outranks it.
func resultOf(live []LiveRef, answers []error) RecheckResult {
	var result RecheckResult
	for i, err := range answers {
		var no *accessapi.Refused
		switch {
		case err == nil:
			result.Allowed = append(result.Allowed, live[i].ID)
		case errors.As(err, &no):
			result.Cut = append(result.Cut, live[i].ID)
		case outranks(err, result.Err):
			result.Err = err
		}
	}
	return result
}
