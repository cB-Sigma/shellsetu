// Package logcontract reads docs/LOGS.md, the list of the relay's log lines that operators alert on, and checks
// log output against it. It is used by tests only: the relay's own tests feed it what the relay logged in real
// scenarios, and its own test checks every logging call in the code against the document. Together they fail when
// a documented message, its level or one of its fields changes without the document.
package logcontract

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"
)

// Field is one documented field of a line.
type Field struct {
	// Type is the JSON type: string, integer, boolean, list or any.
	Type string
	// Personal is yes, indirectly or no (with an explanation after "no").
	Personal string
}

// Message is one documented line: its level and its fields.
type Message struct {
	Level  string
	Fields map[string]Field
}

// Doc is the documented lines, by message.
type Doc map[string]Message

var (
	levelLine = regexp.MustCompile(`^(DEBUG|INFO|WARN|ERROR)\b`)
	fieldRow  = regexp.MustCompile("^\\| `([a-z_]+)` \\| (string|integer|boolean|list|any) \\| ([^|]+) \\|")
)

// Load reads and parses the document at path.
func Load(path string) (Doc, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(string(text))
}

// Parse reads the document: each "### `message`" heading (a message holding a backtick is in double backticks),
// the level that starts the paragraph after it, and the rows of its field table.
func Parse(text string) (Doc, error) {
	doc := Doc{}
	current := ""
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := scanner.Text()
		if message, ok := heading(line); ok {
			if _, twice := doc[message]; twice {
				return nil, fmt.Errorf("%q is documented twice", message)
			}
			current = message
			doc[current] = Message{Fields: map[string]Field{}}
			continue
		}
		if current == "" || !strings.HasPrefix(line, "#") {
			addDetail(doc, current, line)
			continue
		}
		current = ""
	}
	return doc, complete(doc)
}

// heading returns the message of a "### `message`" line.
func heading(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "### ")
	if !ok || !strings.HasPrefix(rest, "`") {
		return "", false
	}
	fence := rest[:len(rest)-len(strings.TrimLeft(rest, "`"))]
	inner, ok := strings.CutSuffix(strings.TrimPrefix(rest, fence), fence)
	return strings.TrimSpace(inner), ok
}

// addDetail reads a line of a message's section: its level, or a row of its table.
func addDetail(doc Doc, message, line string) {
	if message == "" {
		return
	}
	entry := doc[message]
	if match := levelLine.FindStringSubmatch(line); match != nil && entry.Level == "" {
		entry.Level = match[1]
	}
	if match := fieldRow.FindStringSubmatch(line); match != nil {
		entry.Fields[match[1]] = Field{Type: match[2], Personal: strings.TrimSpace(match[3])}
	}
	doc[message] = entry
}

// complete reports a message documented without a level.
func complete(doc Doc) error {
	for message, entry := range doc {
		if entry.Level == "" {
			return fmt.Errorf("%q has no level (its paragraph must start with INFO, WARN, ...)", message)
		}
	}
	return nil
}

// Seen records which fields of which documented messages appeared in the output that was checked.
type Seen map[string]map[string]bool

// Check reads JSON log lines and returns what does not match the document: a documented message at another level,
// a field it does not list, or a field of another type; and an undocumented message at INFO or above. Lines that
// are not JSON are skipped. seen collects what was found, for a test to require that a scenario produced it.
func (d Doc) Check(logs string, seen Seen) []string {
	var problems []string
	for _, text := range strings.Split(logs, "\n") {
		var line map[string]any
		if json.Unmarshal([]byte(text), &line) != nil {
			continue
		}
		problems = append(problems, d.checkLine(line, seen)...)
	}
	return problems
}

// levelDebug is the level no line needs to be documented at.
const levelDebug = "DEBUG"

// standard are the fields every line has.
var standard = map[string]bool{"time": true, "level": true, "msg": true}

func (d Doc) checkLine(line map[string]any, seen Seen) []string {
	message, _ := line["msg"].(string)
	level, _ := line["level"].(string)
	entry, documented := d[message]
	if !documented {
		if level == levelDebug {
			return nil
		}
		return []string{fmt.Sprintf("%s %q is not in docs/LOGS.md", level, message)}
	}
	var problems []string
	if level != entry.Level && level != levelDebug {
		problems = append(problems, fmt.Sprintf("%q is logged at %s, documented at %s", message, level, entry.Level))
	}
	if seen[message] == nil {
		seen[message] = map[string]bool{}
	}
	for key, value := range line {
		if standard[key] {
			continue
		}
		seen[message][key] = true
		if problem := entry.checkField(key, value); problem != "" {
			problems = append(problems, fmt.Sprintf("%q: %s", message, problem))
		}
	}
	return problems
}

func (m Message) checkField(key string, value any) string {
	field, ok := m.Fields[key]
	if !ok {
		return fmt.Sprintf("field %s is not documented", key)
	}
	if !hasType(value, field.Type) {
		return fmt.Sprintf("field %s is %T (%v), documented as %s", key, value, value, field.Type)
	}
	return ""
}

// hasType reports whether a decoded JSON value is of the documented type.
func hasType(value any, kind string) bool {
	switch kind {
	case "string":
		_, ok := value.(string)
		return ok
	case "integer":
		number, ok := value.(float64)
		return ok && number == math.Trunc(number)
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "list":
		_, ok := value.([]any)
		return ok
	}
	return kind == "any"
}

// Missing returns, for the messages given, the documented fields that seen does not hold: what the scenarios that
// were checked never produced. A scenario test lists the messages it covers completely.
func (d Doc) Missing(seen Seen, messages ...string) []string {
	var missing []string
	for _, message := range messages {
		for key := range d[message].Fields {
			if !seen[message][key] {
				missing = append(missing, message+": "+key)
			}
		}
	}
	return missing
}
