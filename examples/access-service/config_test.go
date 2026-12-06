package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validServers are two servers every case below starts from.
const validServers = `
servers:
  - name: web-1
    host: 10.20.0.14
  - name: db-1
    host: 10.20.0.15
groups:
  ops: [ada@example.com]
`

func loadText(t *testing.T, text string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadConfig(path)
	return err
}

// TestAMistypedKeyIsRefused: "form:" for "from:" would otherwise drop the network restriction and grant db-1 from
// anywhere.
func TestAMistypedKeyIsRefused(t *testing.T) {
	err := loadText(t, validServers+`
rules:
  - groups: [ops]
    servers: [db-1]
    form: [192.0.2.0/24]
`)
	if err == nil || !strings.Contains(err.Error(), "form") {
		t.Errorf("err = %v, want the unknown key named", err)
	}
}

func TestAConfigThatWouldMisleadIsRefused(t *testing.T) {
	cases := map[string]string{
		"names no servers":             validServers + "rules:\n  - groups: [ops]\n",
		"names no users":               validServers + "rules:\n  - servers: [web-1]\n",
		"not defined under groups":     validServers + "rules:\n  - groups: [opps]\n    servers: [web-1]\n",
		"not defined under servers":    validServers + "rules:\n  - groups: [ops]\n    servers: [web-2]\n",
		"name \"web-1\" is used twice": "servers:\n  - {name: web-1, host: 10.0.0.1}\n  - {id: other, name: web-1, host: 10.0.0.2}\n",
		"ID \"srv-1\" is used twice":   "servers:\n  - {id: srv-1, name: a, host: 10.0.0.1}\n  - {id: srv-1, name: b, host: 10.0.0.2}\n",
		"name and host are required":   "servers:\n  - name: web-1\n",
	}
	for want, text := range cases {
		if err := loadText(t, text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestTheExampleFileLoads(t *testing.T) {
	config, err := loadConfig("access.example.yaml")
	if err != nil || len(config.Rules) != 3 || len(config.Rules[0].From) != 2 {
		t.Errorf("%+v, %v", config, err)
	}
}

// TestASecondDocumentIsRefused: rules after "---" would be ignored.
func TestASecondDocumentIsRefused(t *testing.T) {
	err := loadText(t, validServers+"rules:\n  - groups: [ops]\n    servers: [web-1]\n---\nrules:\n  - groups: [ops]\n    servers: [db-1]\n")
	if err == nil || !strings.Contains(err.Error(), "more than one YAML document") {
		t.Errorf("err = %v", err)
	}
}
