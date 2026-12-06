package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// loadConfig reads the YAML file and refuses one it cannot trust. Swap this for a call to your inventory, and keep
// the checks: a mistake in an access file must stop the service, never quietly widen what people may open.
func loadConfig(path string) (Config, error) {
	var config Config
	text, err := os.ReadFile(path)
	if err != nil {
		return config, err
	}
	// Strict: a key the file format does not have is an error. Otherwise a typo such as "form:" for "from:" would
	// drop a rule's network restriction without a word.
	decoder := yaml.NewDecoder(bytes.NewReader(text))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("%s: %w", path, err)
	}
	// One document only: rules after a "---" would otherwise be ignored without a word.
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return config, fmt.Errorf("%s: holds more than one YAML document", path)
	}
	for i := range config.Servers {
		if config.Servers[i].ID == "" {
			config.Servers[i].ID = config.Servers[i].Name
		}
	}
	if err := config.validate(); err != nil {
		return config, fmt.Errorf("%s: %w", path, err)
	}
	return config, nil
}

// validate refuses what would make a rule mean something other than it says: servers without a name or address,
// two servers under one name or ID (a rule naming one would grant both), rules that name nobody or nothing, and
// names of groups or servers that do not exist (a typo would grant less than meant, or, after a rename, the wrong
// server).
func (c Config) validate() error {
	names, err := c.serverNames()
	if err != nil {
		return err
	}
	for i, rule := range c.Rules {
		if err := c.checkRule(rule, names); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

// serverNames checks the servers and returns their names.
func (c Config) serverNames() (map[string]bool, error) {
	names, ids := map[string]bool{}, map[string]bool{}
	for i, server := range c.Servers {
		switch {
		case server.Name == "" || server.Host == "":
			return nil, fmt.Errorf("server %d: name and host are required", i+1)
		case server.Port < 0 || server.Port > 65535:
			return nil, fmt.Errorf("server %q: port %d is not 0 (22) or 1 to 65535", server.Name, server.Port)
		case names[server.Name]:
			return nil, fmt.Errorf("server name %q is used twice", server.Name)
		case ids[server.ID]:
			return nil, fmt.Errorf("server ID %q is used twice", server.ID)
		}
		names[server.Name], ids[server.ID] = true, true
	}
	return names, nil
}

// checkRule refuses a rule that names nobody or nothing, or a group or server that does not exist.
func (c Config) checkRule(rule Rule, servers map[string]bool) error {
	if len(rule.Users) == 0 && len(rule.Groups) == 0 {
		return errors.New("names no users and no groups")
	}
	if len(rule.Servers) == 0 {
		return errors.New("names no servers")
	}
	for _, group := range rule.Groups {
		if _, ok := c.Groups[group]; !ok {
			return fmt.Errorf("group %q is not defined under groups", group)
		}
	}
	for _, server := range rule.Servers {
		if server != "*" && !servers[server] {
			return fmt.Errorf("server %q is not defined under servers", server)
		}
	}
	return nil
}
