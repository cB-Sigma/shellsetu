// Package clitext makes text that came from elsewhere (a relay, an issuer, a server) safe to print on a terminal.
package clitext

import (
	"fmt"
	"strings"
)

// Printable is text with its control characters made visible: C0 (but the line feed), DEL and C1 are written as
// \xNN or \uNNNN, so a relay, an issuer or a server cannot move the cursor, change the title or fake a prompt
// (an escape sequence starts with ESC, or with the C1 CSI and OSC characters).
func Printable(text string) string {
	if !strings.ContainsFunc(text, isControl) {
		return text
	}
	var b strings.Builder
	for _, r := range text {
		switch {
		case !isControl(r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func isControl(r rune) bool {
	return (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f)
}
