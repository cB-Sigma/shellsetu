package clitext

import "testing"

func TestControlCharactersAreShownNotObeyed(t *testing.T) {
	cases := map[string]string{
		"plain text, two\nlines":     "plain text, two\nlines",
		"\x1b]0;owned\x07title":      `\x1b]0;owned\x07title`,
		"tab\there\rback":            `tab\x09here\x0dback`,
		"c1 \u009b31m and \u009d0;x": `c1 \u009b31m and \u009d0;x`,
		"del\x7f ünïcode":            `del\x7f ünïcode`,
	}
	for in, want := range cases {
		if got := Printable(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
