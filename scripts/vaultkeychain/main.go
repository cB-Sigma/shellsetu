// Command vaultkeychain prepares a HashiCorp Vault for ShellSetu's keychain (docs/KEYCHAIN.md), through Vault's HTTP
// API and with the operator's own Vault token. It does three things, and only what is missing:
//
//  1. checks that the KV mount exists and is version 2 (with -create-mount it enables one that is missing; an
//     existing mount is never changed);
//  2. writes a policy that gives each signed-in person their own folder, by their identity entity ID;
//  3. adds that policy to the token policies of the JWT role people log in with. Writing a role replaces all of it,
//     so the role is read first and written back complete, with only the policy list extended.
//
// It prints what it would change and changes nothing without -apply. Run twice, the second run finds nothing to do.
// It never logs in and never prints a token.
//
//	VAULT_ADDR=https://vault.example VAULT_TOKEN=... VAULT_JWT_ROLE=example-role go run ./scripts/vaultkeychain
//	... go run ./scripts/vaultkeychain -apply
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "vaultkeychain:", err)
		}
		os.Exit(1)
	}
}

// settings is everything the command was asked to do.
type settings struct {
	addr, token, namespace, caFile string
	jwtMount, jwtRole              string
	kvMount, prefix, policy        string
	apply, createMount             bool
}

var (
	// pathPattern is one or more path segments, the same rule the server applies to VAULT_KEYCHAIN_MOUNT and
	// VAULT_KEYCHAIN_PREFIX: nothing that a URL or a policy would read as anything but a plain path.
	pathPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	namePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

func parse(args []string, getenv func(string) string, out io.Writer) (settings, error) {
	fallback := func(key, otherwise string) string {
		if value := strings.TrimSpace(getenv(key)); value != "" {
			return value
		}
		return otherwise
	}
	var s settings
	flags := flag.NewFlagSet("vaultkeychain", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&s.addr, "addr", fallback("VAULT_ADDR", ""), "Vault's address (VAULT_ADDR)")
	flags.StringVar(&s.token, "token", "", "your Vault token; prefer the VAULT_TOKEN variable, a flag shows in the process list")
	flags.StringVar(&s.namespace, "namespace", fallback("VAULT_NAMESPACE", ""), "Vault namespace, if any (VAULT_NAMESPACE)")
	flags.StringVar(&s.caFile, "ca-cert", fallback("VAULT_CACERT", ""), "PEM file with the CA that signed Vault's certificate (VAULT_CACERT)")
	flags.StringVar(&s.jwtMount, "jwt-mount", fallback("VAULT_JWT_MOUNT", "jwt"), "mount path of the JWT auth method (VAULT_JWT_MOUNT)")
	flags.StringVar(&s.jwtRole, "jwt-role", fallback("VAULT_JWT_ROLE", ""), "the JWT role people log in with (VAULT_JWT_ROLE)")
	flags.StringVar(&s.kvMount, "keychain-mount", fallback("VAULT_KEYCHAIN_MOUNT", "secret"), "mount path of the KV version 2 secrets engine (VAULT_KEYCHAIN_MOUNT)")
	flags.StringVar(&s.prefix, "keychain-prefix", fallback("VAULT_KEYCHAIN_PREFIX", "shellsetu"), "folder in the mount that holds one folder per person (VAULT_KEYCHAIN_PREFIX)")
	flags.StringVar(&s.policy, flagPolicy, "shellsetu-keychain", "name of the policy to write")
	flags.BoolVar(&s.createMount, "create-mount", false, "enable a KV version 2 secrets engine at the mount path if there is none")
	flags.BoolVar(&s.apply, "apply", false, "make the changes; without it they are only printed")
	if err := flags.Parse(args); err != nil {
		return s, err
	}
	if flags.NArg() > 0 {
		return s, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if s.token == "" {
		s.token = strings.TrimSpace(getenv("VAULT_TOKEN"))
	}
	s.jwtMount, s.kvMount, s.prefix = strings.Trim(s.jwtMount, "/"), strings.Trim(s.kvMount, "/"), strings.Trim(s.prefix, "/")
	s.addr = strings.TrimRight(s.addr, "/")
	return s, s.validate()
}

func (s settings) validate() error {
	address, err := url.Parse(s.addr)
	switch {
	case s.addr == "":
		return errors.New("VAULT_ADDR is not set")
	case err != nil || address.Host == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" || (address.Path != "" && address.Path != "/"):
		return fmt.Errorf("VAULT_ADDR=%q is not an address such as https://vault.example", s.addr)
	case address.Scheme != "https" && (address.Scheme != "http" || !loopback(address.Hostname())):
		return fmt.Errorf("VAULT_ADDR=%q must be https (http only for localhost and 127.0.0.1)", s.addr)
	case s.token == "":
		return errors.New("VAULT_TOKEN is not set: log in to Vault yourself first, this command does no login")
	case s.jwtRole == "":
		return errors.New("VAULT_JWT_ROLE is not set: name the JWT role people log in with")
	}
	for _, check := range []struct {
		what, value string
		pattern     *regexp.Regexp
	}{
		{"the JWT mount", s.jwtMount, pathPattern}, {"the JWT role", s.jwtRole, namePattern},
		{"the keychain mount", s.kvMount, pathPattern}, {"the keychain prefix", s.prefix, pathPattern},
		{"the policy name", s.policy, namePattern},
	} {
		if !check.pattern.MatchString(check.value) || strings.Contains(check.value, "..") || len(check.value) > 128 {
			return fmt.Errorf("%s %q may hold only letters, digits, '.', '_' and '-' (and single slashes in a path)", check.what, check.value)
		}
	}
	return nil
}

func loopback(host string) bool { return host == "localhost" || host == "127.0.0.1" }

// policyText is the policy: the person's own folder, by the entity ID Vault fills in for whoever presents the token.
func policyText(mount, prefix string) string {
	return fmt.Sprintf(`# ShellSetu keychain: each signed-in person reaches their own folder, and nobody else's.
# Written by scripts/vaultkeychain of ShellSetu; see docs/KEYCHAIN.md there.
path "%[1]s/data/%[2]s/{{identity.entity.id}}/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "%[1]s/metadata/%[2]s/{{identity.entity.id}}/*" {
  capabilities = ["list", "read", "delete"]
}
`, mount, prefix)
}

// change is one thing the command would do to Vault.
type change struct {
	// says is what is printed, in full, before anything is done.
	says string
	do   func() error
}

func run(args []string, getenv func(string) string, out io.Writer) error {
	s, err := parse(args, getenv, out)
	if err != nil {
		return err
	}
	client, err := newVault(s)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Vault %s\n  keychain folders: %s/data/%s/<entity ID>/\n  policy: %s\n  JWT role: auth/%s/role/%s\n\n", s.addr, s.kvMount, s.prefix, s.policy, s.jwtMount, s.jwtRole)

	var changes []change
	for _, plan := range []func(*vault, settings, io.Writer) (*change, error){planMount, planPolicy, planRole} {
		found, err := plan(client, s, out)
		if err != nil {
			return err
		}
		if found != nil {
			changes = append(changes, *found)
		}
	}
	if len(changes) == 0 {
		fmt.Fprintln(out, "\nNothing to do: this Vault is already set up for the keychain.")
		return nil
	}
	fmt.Fprintf(out, "\n%d change(s):\n", len(changes))
	for index, found := range changes {
		fmt.Fprintf(out, "\n%d. %s\n", index+1, found.says)
	}
	if !s.apply {
		fmt.Fprintln(out, "\nNothing was changed. Run again with -apply to make these changes.")
		return nil
	}
	fmt.Fprintln(out)
	for index, found := range changes {
		if err := found.do(); err != nil {
			return fmt.Errorf("change %d failed (the ones before it were made): %w", index+1, err)
		}
		fmt.Fprintf(out, "done: change %d\n", index+1)
	}
	fmt.Fprintln(out, "\nThe keychain is set up. People see it in ShellSetu the next time they sign in.")
	return nil
}

// planMount checks the KV mount. One that exists is never changed: a mount of another kind is an error.
func planMount(client *vault, s settings, out io.Writer) (*change, error) {
	status, answer, err := client.call(http.MethodGet, "sys/mounts/"+s.kvMount, nil)
	if err != nil {
		return nil, err
	}
	// Vault answers 400 "No secret engine mount at ..." for a mount that does not exist.
	if status == http.StatusBadRequest || status == http.StatusNotFound {
		if !s.createMount {
			return nil, fmt.Errorf("there is no secrets engine at %s/: enable a KV version 2 engine there, or run again with -create-mount", s.kvMount)
		}
		fmt.Fprintf(out, "mount  %s/ does not exist\n", s.kvMount)
		return &change{
			says: fmt.Sprintf("Enable a KV version 2 secrets engine at %s/ (sys/mounts/%s).", s.kvMount, s.kvMount),
			do: func() error {
				body := map[string]any{"type": "kv", "options": map[string]string{"version": "2"}, "description": "ShellSetu keychains"}
				return client.write("sys/mounts/"+s.kvMount, body)
			},
		}, nil
	}
	if status != http.StatusOK {
		return nil, refusal("reading the mount "+s.kvMount+"/", status, answer)
	}
	kind, version := mountKind(answer)
	if kind != "kv" || version != "2" {
		return nil, fmt.Errorf("the mount %s/ exists but is %q version %q, not KV version 2; this command never changes an existing mount, so name another with -keychain-mount", s.kvMount, kind, version)
	}
	fmt.Fprintf(out, "mount  %s/ is KV version 2: nothing to do\n", s.kvMount)
	return nil, nil
}

// mountKind reads a mount's type and KV version from sys/mounts/<path>, whose fields are under "data" and, in older
// versions, at the top.
func mountKind(answer map[string]any) (kind, version string) {
	for _, level := range []any{answer["data"], answer} {
		fields, _ := level.(map[string]any)
		if text, ok := fields["type"].(string); ok && kind == "" {
			kind = text
			options, _ := fields["options"].(map[string]any)
			version, _ = options["version"].(string)
		}
	}
	return kind, version
}

func planPolicy(client *vault, s settings, out io.Writer) (*change, error) {
	want := policyText(s.kvMount, s.prefix)
	status, answer, err := client.call(http.MethodGet, "sys/policies/acl/"+s.policy, nil)
	if err != nil {
		return nil, err
	}
	says := fmt.Sprintf("Write the policy %s (sys/policies/acl/%s):\n\n%s", s.policy, s.policy, indent(want))
	switch status {
	case http.StatusNotFound:
		fmt.Fprintf(out, "policy %s does not exist\n", s.policy)
	case http.StatusOK:
		data, _ := answer["data"].(map[string]any)
		have, _ := data[fieldPolicy].(string)
		if strings.TrimSpace(have) == strings.TrimSpace(want) {
			fmt.Fprintf(out, "policy %s is as it should be: nothing to do\n", s.policy)
			return nil, nil
		}
		fmt.Fprintf(out, "policy %s exists with other content\n", s.policy)
		says = fmt.Sprintf("Replace the policy %s (sys/policies/acl/%s). It is now:\n\n%s\nand becomes:\n\n%s", s.policy, s.policy, indent(have), indent(want))
	default:
		return nil, refusal("reading the policy "+s.policy, status, answer)
	}
	return &change{says: says, do: func() error { return client.write("sys/policies/acl/"+s.policy, map[string]any{fieldPolicy: want}) }}, nil
}

func indent(text string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(text, "\n"), "\n", "\n    ") + "\n"
}

// flagPolicy is the flag that names the policy to write.
const flagPolicy = "policy"

// fieldPolicy is an ACL policy's text in Vault's answer and in the request that writes it.
const fieldPolicy = "policy"

// The role's two lists of policies: the current field, and the one it replaced, which some roles still carry.
const (
	fieldTokenPolicies = "token_policies"
	fieldPolicies      = "policies"
)

// planRole adds the policy to the JWT role's token policies. The role is written back whole, exactly as it was read,
// because Vault replaces a role on write: a field left out would be reset to its default.
func planRole(client *vault, s settings, out io.Writer) (*change, error) {
	path := "auth/" + s.jwtMount + "/role/" + s.jwtRole
	role, err := client.role(path)
	if err != nil {
		return nil, err
	}
	policies, err := textList(role[fieldTokenPolicies])
	if err != nil {
		return nil, fmt.Errorf("the role %s has token_policies that are not a list of names; it is left alone", path)
	}
	if slices.Contains(policies, s.policy) {
		fmt.Fprintf(out, "role   %s already has the policy: nothing to do\n", path)
		return nil, nil
	}
	fmt.Fprintf(out, "role   %s does not have the policy\n", path)
	next := extended(role, s.policy)
	others := make([]string, 0, len(role))
	for name := range role {
		if name != fieldTokenPolicies && name != fieldPolicies {
			others = append(others, name)
		}
	}
	sort.Strings(others)
	says := fmt.Sprintf("Add the policy to the role %s:\n    token_policies: %s -> %s\n    Vault replaces a role when it is written, so its %d other fields are written back exactly as they were read:\n    %s",
		path, show(policies), show(append(policies, s.policy)), len(others), strings.Join(others, ", "))
	return &change{says: says, do: func() error { return client.replaceRole(path, role, next) }}, nil
}

// extended is the role as read, with the policy added to its policy lists and nothing else touched.
func extended(role map[string]any, policy string) map[string]any {
	next := make(map[string]any, len(role))
	for name, value := range role {
		next[name] = value
	}
	policies, _ := textList(role[fieldTokenPolicies])
	next[fieldTokenPolicies] = append(policies, policy)
	// A role first written with the older "policies" field answers with both lists; they are kept the same.
	if old, err := textList(role[fieldPolicies]); err == nil && role[fieldPolicies] != nil && !slices.Contains(old, policy) {
		next[fieldPolicies] = append(old, policy)
	}
	return next
}

func show(names []string) string { return "[" + strings.Join(names, ", ") + "]" }

// textList reads a JSON list of strings; nil is an empty list.
func textList(value any) ([]string, error) {
	if value == nil {
		return []string{}, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, errors.New("not a list")
	}
	names := make([]string, 0, len(list))
	for _, item := range list {
		name, ok := item.(string)
		if !ok {
			return nil, errors.New("not a list of names")
		}
		names = append(names, name)
	}
	return names, nil
}

// vault is the few requests the command makes, with the operator's token.
type vault struct {
	s      settings
	client *http.Client
}

func newVault(s settings) (*vault, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if s.caFile != "" {
		pem, err := os.ReadFile(s.caFile)
		if err != nil {
			return nil, fmt.Errorf("reading the CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", s.caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &vault{s: s, client: &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		// A redirect (a standby node pointing at the active one) is not followed: the token would go with it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// call makes one request and returns the status and the decoded answer (nil when there is none).
func (v *vault) call(method, path string, body any) (int, map[string]any, error) {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, v.s.addr+"/v1/"+path, payload)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Token", v.s.token)
	req.Header.Set("X-Vault-Request", "true")
	if v.s.namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.s.namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := v.client.Do(req)
	if err != nil {
		// The error names the address, never a header.
		return 0, nil, fmt.Errorf("Vault could not be reached: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return 0, nil, fmt.Errorf("Vault answered with a redirect to %s; give that node's address as VAULT_ADDR", response.Header.Get("Location"))
	}
	var answer map[string]any
	decoder := json.NewDecoder(io.LimitReader(response.Body, 4<<20))
	// Numbers are written back as they were read, digit for digit.
	decoder.UseNumber()
	if err := decoder.Decode(&answer); err != nil && !errors.Is(err, io.EOF) {
		answer = nil
	}
	return response.StatusCode, answer, nil
}

// refusal turns an answer that is not a success into an error with Vault's own words.
func refusal(doing string, status int, answer map[string]any) error {
	reasons, _ := textList(answer["errors"])
	if status == http.StatusForbidden {
		return fmt.Errorf("%s: permission denied (403); your token may not do this", doing)
	}
	if len(reasons) == 0 {
		return fmt.Errorf("%s: Vault answered status %d", doing, status)
	}
	return fmt.Errorf("%s: %s (status %d)", doing, strings.Join(reasons, "; "), status)
}

func (v *vault) write(path string, body any) error {
	status, answer, err := v.call(http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return refusal("writing "+path, status, answer)
	}
	return nil
}

func (v *vault) role(path string) (map[string]any, error) {
	status, answer, err := v.call(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("there is no role at %s: check VAULT_JWT_MOUNT and VAULT_JWT_ROLE", path)
	}
	role, ok := answer["data"].(map[string]any)
	if status != http.StatusOK || !ok || len(role) == 0 {
		return nil, refusal("reading the role "+path, status, answer)
	}
	return role, nil
}

// replaceRole writes the role and reads it back: every field but the policy lists must be what it was before. If
// one is not, the role as it was is written again and the difference reported.
func (v *vault) replaceRole(path string, before, next map[string]any) error {
	if err := v.write(path, next); err != nil {
		return err
	}
	after, err := v.role(path)
	if err != nil {
		return fmt.Errorf("the role was written but could not be read back to check it: %w", err)
	}
	changed := differing(before, after)
	wanted, _ := next[fieldTokenPolicies].([]string)
	got, _ := textList(after[fieldTokenPolicies])
	if !sameNames(wanted, got) {
		changed = append(changed, fieldTokenPolicies)
	}
	if len(changed) == 0 {
		return nil
	}
	fields := strings.Join(changed, ", ")
	if restoreErr := v.write(path, before); restoreErr != nil {
		return fmt.Errorf("after the write these fields of the role were not what they should be: %s; writing the role back as it was failed too (%w). Check the role by hand", fields, restoreErr)
	}
	return fmt.Errorf("after the write these fields of the role were not what they should be: %s; the role was written back as it was. Add the policy to the role by hand", fields)
}

// differing names the fields, other than the policy lists, that are not the same in both (sameValue).
func differing(before, after map[string]any) []string {
	names := map[string]bool{}
	for name := range before {
		names[name] = true
	}
	for name := range after {
		names[name] = true
	}
	var changed []string
	for name := range names {
		if name == fieldTokenPolicies || name == fieldPolicies {
			continue
		}
		if !sameValue(before[name], after[name]) {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	return changed
}

// sameValue: a and b are equal, where null, a field that is not there and an empty list are one and the same. Vault
// answers null for a list a role was created without (allowed_redirect_uris and oidc_scopes of a role made with the
// Vault CLI) and [] once the role has been written back with it: no change. Any other difference is one.
func sameValue(a, b any) bool {
	if emptyList(a) && emptyList(b) {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// emptyList: value is null (or not there) or a list with nothing in it.
func emptyList(value any) bool {
	if value == nil {
		return true
	}
	list, ok := value.([]any)
	return ok && len(list) == 0
}

func sameNames(a, b []string) bool {
	left, right := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(left)
	sort.Strings(right)
	return reflect.DeepEqual(left, right)
}
