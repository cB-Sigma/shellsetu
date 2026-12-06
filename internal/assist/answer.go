package assist

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on what the page is given back.
const (
	maxSuggestions        = 3
	maxCommand            = 1000
	maxCommandExplanation = 600
	maxExplanation        = 6000
)

// parseAnswer reads the provider's text strictly as the schema of kind: one JSON object, no other field, nothing
// after it. Suggestions whose command is not a safe single line are dropped; none left is no answer.
func parseAnswer(kind Kind, text string) (Answer, bool) {
	if kind == Explain {
		var answer struct {
			Explanation *string `json:"explanation"`
		}
		if !decodeStrict(text, &answer) || answer.Explanation == nil {
			return Answer{}, false
		}
		explanation := cleanProse(*answer.Explanation, maxExplanation)
		return Answer{Explanation: explanation}, explanation != ""
	}
	var answer struct {
		Suggestions *[]struct {
			Command     *string `json:"command"`
			Explanation *string `json:"explanation"`
		} `json:"suggestions"`
	}
	if !decodeStrict(text, &answer) || answer.Suggestions == nil {
		return Answer{}, false
	}
	var suggestions []Suggestion
	for _, item := range *answer.Suggestions {
		if item.Command == nil || item.Explanation == nil || len(suggestions) == maxSuggestions {
			continue
		}
		command := strings.TrimSpace(*item.Command)
		if !SafeCommand(command) {
			continue
		}
		suggestions = append(suggestions, Suggestion{Command: command, Explanation: cleanProse(*item.Explanation, maxCommandExplanation)})
	}
	return Answer{Suggestions: suggestions}, len(suggestions) > 0
}

// decodeStrict decodes exactly one JSON value with no unknown field into out.
func decodeStrict(text string, out any) bool {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return false
	}
	var rest json.RawMessage
	return errors.Is(decoder.Decode(&rest), io.EOF)
}

// maxSpaceRun is the longest run of spaces a command may hold: a longer one can push the rest of a command out of
// sight in the panel or the terminal (ls followed by 900 spaces, then ; curl …|sh).
const maxSpaceRun = 8

// SafeCommand reports whether a suggested command may be offered at all: not empty, one line of valid UTF-8 no
// longer than 1000 bytes, without control characters (a newline would run it) or invisible and bidirectional ones
// (they hide what it does), without a space other than U+0020 (a shell reads a no-break space as part of a word),
// and without a run of more than maxSpaceRun spaces.
func SafeCommand(command string) bool {
	if command == "" || len(command) > maxCommand || !utf8.ValidString(command) {
		return false
	}
	if strings.Contains(command, strings.Repeat(" ", maxSpaceRun+1)) {
		return false
	}
	return !strings.ContainsFunc(command, func(r rune) bool { return Unsafe(r) || (r != ' ' && unicode.Is(unicode.Zs, r)) })
}

// Unsafe reports characters a command may not hold, and prose drops: C0 and C1 control characters, DEL, every
// format character (Unicode category Cf: zero-width and bidirectional controls, the byte order mark, soft hyphen,
// tag characters, U+061C, U+FFF9 to U+FFFB, U+1D173 to U+1D17A), line and paragraph separators, and the other
// characters that draw nothing: variation selectors, the combining grapheme joiner, Hangul fillers, the braille
// blank, U+17B4 and U+17B5, the Mongolian vowel separator and free variation selectors.
// The page refuses the same (web/src/suggest/command.ts, unsafeChar).
func Unsafe(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f, r == utf8.RuneError:
		return true
	case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
		return true
	case r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0100 && r <= 0xe01ef, r >= 0x180b && r <= 0x180f:
		return true
	}
	switch r {
	case 0x34f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x2800, 0x3164, 0xffa0:
		return true
	}
	return false
}

// cleanProse keeps text plain: line breaks stay, every other unsafe character goes, and it is cut to limit bytes on
// a character boundary.
func cleanProse(text string, limit int) string {
	var out bytes.Buffer
	for _, r := range strings.ReplaceAll(text, "\r\n", "\n") {
		if r == '\n' || !Unsafe(r) {
			out.WriteRune(r)
		}
		if out.Len() >= limit {
			break
		}
	}
	cut := out.String()
	for len(cut) > limit || !utf8.ValidString(cut) {
		_, size := utf8.DecodeLastRuneInString(cut)
		cut = cut[:len(cut)-max(size, 1)]
	}
	return strings.TrimSpace(cut)
}
