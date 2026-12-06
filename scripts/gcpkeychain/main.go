// Command gcpkeychain prepares GCP Secret Manager for ShellSetu's GCP keychain (KEYCHAIN_DRIVER=gcp,
// docs/KEYCHAIN.md "GCP Secret Manager"), through the Secret Manager and Resource Manager REST APIs and with the
// operator's own Google access token. Secret Manager has no way to say "each person their own secret" in one rule
// (allow policies have no principal variables), so every person gets a secret and a binding of their own:
//
//  1. for each person in the list (workforce subject and e-mail address): a secret named
//     <prefix><hex SHA-256 of the subject>, labelled as managed here and with the deployment's name (-deployment,
//     required), with a first version holding an empty keychain,
//     and on that secret only the keychain roles (by default roles/secretmanager.secretAccessor and
//     roles/secretmanager.secretVersionAdder) for exactly
//     principal://iam.googleapis.com/locations/global/workforcePools/<pool>/subject/<subject>;
//  2. only on this deployment's secrets (a managed secret of another deployment is left alone, and one with no
//     deployment label stops the run): for every managed secret whose person is not in the list (left, or their
//     subject changed), every managed secret
//     under another prefix or in another location (found globally and in every region; the relay no longer reads
//     it), every other member of the keychain roles on a managed secret, and every grant on it to a principal of the
//     pool that is not its person's current roles (conditional grants included): the binding is removed. The secret
//     and its data are kept; -delete-departed deletes a departed person's secret under the current prefix and
//     location only;
//  3. with -prune N: the versions of each managed secret older than its N newest are destroyed (they are billed and
//     still hold what was deleted from the keychain);
//  4. with -grant-usage: roles/serviceusage.serviceUsageConsumer on the quota project for the whole pool
//     (principalSet://.../workforcePools/<pool>/*), which the page's STS exchange needs (options.userProject).
//
// It prints what it would change and changes nothing without -apply. Run twice, the second run finds nothing to do.
// It never reads a secret's value, never logs in and never prints a token. A custom role of -roles is read first and
// refused when it holds more than secretmanager.versions.access and secretmanager.versions.add. A person's secret that
// grants anything to anyone outside the pool stops the run (someone may have made it first to read their keychain);
// on a departed person's, other members' bindings are left as they are, and so are the project's other bindings.
//
//	export GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)"
//	go run ./scripts/gcpkeychain -project example-project -pool shellsetu -deployment prod -people people.txt
//	go run ./scripts/gcpkeychain -project example-project -pool shellsetu -deployment prod -people people.txt -apply
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "gcpkeychain:", err)
		}
		os.Exit(1)
	}
}

const (
	// DefaultSecretPrefix is KEYCHAIN_GCP_SECRET_PREFIX's default; the relay uses the same.
	DefaultSecretPrefix = "shellsetu-kc-"
	// The label every secret made here carries; only secrets with it are ever changed or removed.
	managedLabel, managedValue = "managed-by", "shellsetu-keychain"
	// deploymentLabel names the deployment a managed secret is for (-deployment): only that deployment's are touched,
	// so a staging and a production deployment can share a project.
	deploymentLabel = "shellsetu-deployment"
	// Annotations that say whose a secret is: the subject is needed to recognise a departed person (the name is a hash).
	annotationSubject, annotationEmail = "shellsetu-subject", "shellsetu-email"
	usageRole                          = "roles/serviceusage.serviceUsageConsumer"
	// emptyKeychain is the first version of every secret: the page's document format (FORMAT 1) with nothing in it.
	emptyKeychain = `{"v":1,"index":{"v":1,"keys":[],"identities":[]},"keys":{},"identities":{}}`
)

// defaultRoles are granted on a person's own secret: read every version, add a version. Nothing else.
var defaultRoles = []string{"roles/secretmanager.secretAccessor", "roles/secretmanager.secretVersionAdder"}

// predefinedRoles are the predefined roles -roles may name: the two defaults, and secretVersionManager (which also
// lets the person disable, enable and destroy their own versions). Any other predefined role (roles/owner,
// roles/secretmanager.admin…) would give the person more than their keychain.
var predefinedRoles = []string{"roles/secretmanager.secretAccessor", "roles/secretmanager.secretVersionAdder", "roles/secretmanager.secretVersionManager"}

// Endpoints; tests point them at a fake.
var (
	secretManagerEndpoint = func(location string) string {
		if location == "" {
			return "https://secretmanager.googleapis.com"
		}
		return "https://secretmanager." + location + ".rep.googleapis.com"
	}
	resourceManagerEndpoint = "https://cloudresourcemanager.googleapis.com"
	iamEndpoint             = "https://iam.googleapis.com"
)

// customRolePermissions are all a custom keychain role may hold: what the page does (read a version, add one).
var customRolePermissions = []string{"secretmanager.versions.access", "secretmanager.versions.add"}

// settings is everything the command was asked to do.
type settings struct {
	token, project, quotaProject, pool, location, prefix, peopleFile, deployment string
	roles                                                                        []string
	apply, deleteDeparted, grantUsage                                            bool
	prune, maxRemovals                                                           int
}

var (
	projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	poolPattern    = regexp.MustCompile(`^[a-z][a-z0-9-]{4,61}[a-z0-9]$`)
	regionPattern  = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]{1,2}$`)
	// A secret ID is [A-Za-z0-9_-]{1,255}; the prefix leaves room for 64 hex digits.
	prefixPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	// A custom role: the keychain roles may be one of the project's or the organisation's own (docs/KEYCHAIN.md).
	customRolePattern = regexp.MustCompile(`^(projects/[a-z][a-z0-9-]{4,28}[a-z0-9]|organizations/[0-9]{1,20})/roles/[A-Za-z0-9_.]{3,64}$`)
	// A deployment's name: a label value (lower-case letters, digits, '_' and '-', at most 63).
	deploymentPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	// hashPattern is what follows the prefix in a person's secret ID: the subject's SHA-256 in lower-case hex.
	hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// A project number, which the quota project may be given as.
	projectNumberPattern = regexp.MustCompile(`^[0-9]{1,20}$`)
	// SubjectPattern is what a subject may hold here and in the page: at most 127 bytes (google.subject's limit), and
	// nothing that would change the meaning of a principal identifier (no '/', no space).
	SubjectPattern = regexp.MustCompile(`^[A-Za-z0-9._@|+=:-]{1,127}$`)
	emailPattern   = regexp.MustCompile(`^[^\s@]{1,64}@[^\s@]{1,253}$`)
)

func parse(args []string, getenv func(string) string, out io.Writer) (settings, error) {
	fallback := func(key, otherwise string) string {
		if value := strings.TrimSpace(getenv(key)); value != "" {
			return value
		}
		return otherwise
	}
	var s settings
	var roles string
	flags := flag.NewFlagSet("gcpkeychain", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&s.project, "project", fallback("KEYCHAIN_GCP_PROJECT", ""), "project ID that holds the secrets (KEYCHAIN_GCP_PROJECT)")
	flags.StringVar(&s.quotaProject, "quota-project", fallback("KEYCHAIN_GCP_QUOTA_PROJECT", ""), "project the page bills its calls to, for -grant-usage (KEYCHAIN_GCP_QUOTA_PROJECT; default -project)")
	flags.StringVar(&s.pool, "pool", fallback("KEYCHAIN_GCP_WORKFORCE_POOL", ""), "workforce pool ID (KEYCHAIN_GCP_WORKFORCE_POOL)")
	flags.StringVar(&s.location, "location", fallback("KEYCHAIN_GCP_LOCATION", ""), "region for regional secrets; empty or global: global secrets with automatic replication (KEYCHAIN_GCP_LOCATION)")
	flags.StringVar(&s.prefix, "secret-prefix", fallback("KEYCHAIN_GCP_SECRET_PREFIX", DefaultSecretPrefix), "start of every keychain secret's ID (KEYCHAIN_GCP_SECRET_PREFIX)")
	flags.StringVar(&s.deployment, "deployment", "", "name of this deployment (required), put on every secret it makes (label "+deploymentLabel+"); only secrets with it are changed. Each deployment in a project needs its own")
	flags.StringVar(&s.peopleFile, "people", "", "file with one person per line: <workforce subject> <e-mail address>; '#' starts a comment")
	flags.StringVar(&roles, "roles", strings.Join(defaultRoles, ","), "roles each person gets on their own secret, comma-separated")
	flags.BoolVar(&s.deleteDeparted, "delete-departed", false, "delete the secrets (and all data) of people not in the list, not only their bindings")
	flags.IntVar(&s.prune, "prune", 0, "destroy all but the newest N versions of each person's secret (0: do not prune; at least 2 otherwise)")
	flags.BoolVar(&s.grantUsage, "grant-usage", false, "grant "+usageRole+" on the quota project to the whole pool")
	flags.IntVar(&s.maxRemovals, "max-removals", 5, "refuse to take away more than this many people's access in one run (a truncated list must not lock everyone out)")
	flags.BoolVar(&s.apply, "apply", false, "make the changes; without it they are only printed")
	if err := flags.Parse(args); err != nil {
		return s, err
	}
	if flags.NArg() > 0 {
		return s, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	// The token comes from the environment only: a flag would show in the process list.
	s.token = fallback("GOOGLE_OAUTH_ACCESS_TOKEN", fallback("CLOUDSDK_AUTH_ACCESS_TOKEN", ""))
	if s.location == "global" {
		s.location = ""
	}
	if s.quotaProject == "" {
		s.quotaProject = s.project
	}
	for _, role := range strings.Split(roles, ",") {
		if role = strings.TrimSpace(role); role != "" && !slices.Contains(s.roles, role) {
			s.roles = append(s.roles, role)
		}
	}
	return s, s.validate()
}

func (s settings) validate() error {
	switch {
	case s.token == "":
		return errors.New("GOOGLE_OAUTH_ACCESS_TOKEN is not set: export GOOGLE_OAUTH_ACCESS_TOKEN=\"$(gcloud auth print-access-token)\"; this command does no login")
	case !projectPattern.MatchString(s.project):
		return fmt.Errorf("the project %q is not a project ID (6 to 30 lower-case letters, digits and '-')", s.project)
	case !projectPattern.MatchString(s.quotaProject) && !projectNumberPattern.MatchString(s.quotaProject):
		return fmt.Errorf("the quota project %q is not a project ID or number", s.quotaProject)
	case !poolPattern.MatchString(s.pool) || strings.HasPrefix(s.pool, "gcp-"):
		return fmt.Errorf("the workforce pool %q is not a pool ID (6 to 63 lower-case letters, digits and '-', not starting with gcp-)", s.pool)
	case s.location != "" && !regionPattern.MatchString(s.location):
		return fmt.Errorf("the location %q is not a region such as europe-west3 (leave it empty for global secrets)", s.location)
	case !prefixPattern.MatchString(s.prefix):
		return fmt.Errorf("the secret prefix %q may hold only letters, digits, '_' and '-' (at most 64, starting with a letter)", s.prefix)
	case s.deployment == "":
		return errors.New("-deployment is not set: name this deployment (e.g. prod or staging). Only secrets labelled with that name are ever changed, so another deployment in the same project, even on the same pool, is left alone; there is no default, since two deployments given the same name would take each other's grants away")
	case !deploymentPattern.MatchString(s.deployment):
		return fmt.Errorf("the deployment %q is not a label value (lower-case letters, digits, '_' and '-', at most 63, starting with a letter)", s.deployment)
	case s.peopleFile == "":
		return errors.New("-people is not set: name the file that lists who has a keychain")
	case len(s.roles) == 0:
		return errors.New("-roles is empty")
	case s.prune == 1 || s.prune < 0:
		return errors.New("-prune keeps at least the 2 newest versions (the page reads the version before its own write when two writes meet)")
	case s.maxRemovals < 0:
		return errors.New("-max-removals cannot be negative")
	}
	for _, role := range s.roles {
		if !slices.Contains(predefinedRoles, role) && !s.customRole(role) {
			return fmt.Errorf("%q is not a keychain role: %s, or a custom role (projects/%s/roles/<id> or organizations/<number>/roles/<id>)", role, strings.Join(predefinedRoles, ", "), s.project)
		}
	}
	return nil
}

// projectName is the resource name of the project that holds the secrets.
func (s settings) projectName() string { return "projects/" + s.project }

// ownID: whether id is a person's secret ID under -secret-prefix: the prefix, then exactly the 64 hex digits of a
// SHA-256 (so a longer prefix that starts with this one is not this one).
func (s settings) ownID(id string) bool {
	rest, ok := strings.CutPrefix(id, s.prefix)
	return ok && hashPattern.MatchString(rest)
}

// customRole: whether role names a custom role of the project that holds the secrets, or of an organisation.
func (s settings) customRole(role string) bool {
	return customRolePattern.MatchString(role) && (strings.HasPrefix(role, "organizations/") || strings.HasPrefix(role, s.projectName()+"/roles/"))
}

// person is one line of the list.
type person struct{ subject, email string }

// SecretID is a person's secret: the prefix and the SHA-256 of the subject, so no subject is in a secret's name. The
// page computes the same name from the same claim.
func SecretID(prefix, subject string) string {
	sum := sha256.Sum256([]byte(subject))
	return prefix + hex.EncodeToString(sum[:])
}

// Member is the IAM principal of one person of the pool.
func Member(pool, subject string) string {
	return "principal://iam.googleapis.com/locations/global/workforcePools/" + pool + "/subject/" + subject
}

func poolMembers(pool string) string {
	return "principalSet://iam.googleapis.com/locations/global/workforcePools/" + pool + "/*"
}

// readPeople reads the list. Any line that is not exactly a valid subject and address is an error: a list that cannot
// be read in full is never acted on, because people missing from it lose their access.
func readPeople(text io.Reader) ([]person, error) {
	var people []person
	subjects, emails := map[string]int{}, map[string]int{}
	scanner := bufio.NewScanner(text)
	for number := 1; scanner.Scan(); number++ {
		someone, err := personOn(scanner.Text(), number)
		if err != nil {
			return nil, err
		}
		if someone == nil {
			continue
		}
		if first, ok := subjects[someone.subject]; ok {
			return nil, fmt.Errorf("line %d: the subject is already on line %d", number, first)
		}
		if first, ok := emails[someone.email]; ok {
			return nil, fmt.Errorf("line %d: %s is already on line %d with another subject", number, someone.email, first)
		}
		subjects[someone.subject], emails[someone.email] = number, number
		people = append(people, *someone)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(people) == 0 {
		return nil, errors.New("the list names nobody; to remove everyone's access, see docs/KEYCHAIN.md \"Removing the feature\"")
	}
	return people, nil
}

// personOn reads one line of the list: nil for a blank line or a comment, an error for anything but a valid subject
// and address.
func personOn(text string, number int) (*person, error) {
	line, _, _ := strings.Cut(text, "#")
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil, nil
	}
	if len(fields) != 2 {
		return nil, fmt.Errorf("line %d: want <subject> <e-mail address>, found %d fields", number, len(fields))
	}
	subject, email := fields[0], strings.ToLower(fields[1])
	if !SubjectPattern.MatchString(subject) {
		return nil, fmt.Errorf("line %d: the subject may hold only letters, digits and . _ @ | + = : - (at most 127)", number)
	}
	if !emailPattern.MatchString(email) {
		return nil, fmt.Errorf("line %d: %q is not an e-mail address", number, fields[1])
	}
	return &person{subject: subject, email: email}, nil
}

// change is one thing the command would do.
type change struct {
	says string
	// removes is true when it takes someone's access away (counted against -max-removals).
	removes bool
	do      func() error
}

func run(args []string, getenv func(string) string, out io.Writer) error {
	s, err := parse(args, getenv, out)
	if err != nil {
		return err
	}
	file, err := os.Open(s.peopleFile)
	if err != nil {
		return fmt.Errorf("reading the list of people: %w", err)
	}
	people, err := readPeople(file)
	_ = file.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", s.peopleFile, err)
	}
	client := newClient(s)
	if err := client.checkCustomRoles(); err != nil {
		return err
	}
	where := "global, automatic replication"
	if s.location != "" {
		where = "regional, " + s.location
	}
	fmt.Fprintf(out, "Project %s (%s secrets)\n  secrets: %s<SHA-256 of the subject>\n  members: %s\n  roles on each person's own secret: %s\n  people in the list: %d\n\n",
		s.project, where, s.prefix, Member(s.pool, "<subject>"), strings.Join(s.roles, ", "), len(people))

	changes, err := plan(client, s, people, out)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		fmt.Fprintln(out, "\nNothing to do: every person in the list has their keychain secret and nobody else has one.")
		return nil
	}
	removals := removalsIn(changes)
	fmt.Fprintf(out, "\n%d change(s), %d of them taking access away:\n", len(changes), removals)
	for index, found := range changes {
		fmt.Fprintf(out, "\n%d. %s\n", index+1, found.says)
	}
	if removals > s.maxRemovals {
		return fmt.Errorf("this would take %d people's access away, more than -max-removals %d; check the list, then run again with a larger -max-removals", removals, s.maxRemovals)
	}
	if !s.apply {
		fmt.Fprintln(out, "\nNothing was changed. Run again with -apply to make these changes.")
		return nil
	}
	fmt.Fprintln(out)
	for index, found := range changes {
		if err := found.do(); err != nil {
			return fmt.Errorf("change %d failed (the ones before it were made; run again to finish): %w", index+1, err)
		}
		fmt.Fprintf(out, "done: change %d\n", index+1)
	}
	fmt.Fprintln(out, "\nDone. People in the list have their keychain the next time they open it.")
	return nil
}

// removalsIn counts the changes that take someone's access away.
func removalsIn(changes []change) int {
	removals := 0
	for _, found := range changes {
		if found.removes {
			removals++
		}
	}
	return removals
}

// current is the managed secrets the relay reads, under -secret-prefix in -location, by ID.
func current(labelled []*secret, s settings) map[string]*secret {
	managed := map[string]*secret{}
	for _, found := range labelled {
		if found.here && s.ownID(found.id()) {
			managed[found.id()] = found
		}
	}
	return managed
}

// departed is every managed secret the relay reads for nobody in the list: those of `managed` whose person is not
// listed (by ID), then any under another prefix or in another location (-secret-prefix or -location changed since),
// whoever's they were.
func departed(labelled []*secret, managed map[string]*secret, listed map[string]bool) []*secret {
	ids := make([]string, 0, len(managed))
	for id := range managed {
		if !listed[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	found := make([]*secret, 0, len(ids))
	for _, id := range ids {
		found = append(found, managed[id])
	}
	var elsewhere []*secret
	for _, have := range labelled {
		if managed[have.id()] != have {
			elsewhere = append(elsewhere, have)
		}
	}
	sort.Slice(elsewhere, func(i, j int) bool { return elsewhere[i].at < elsewhere[j].at })
	return append(found, elsewhere...)
}

// plan works out every change; it only reads.
func plan(client *gcp, s settings, people []person, out io.Writer) ([]change, error) {
	labelled, err := client.managedSecrets()
	if err != nil {
		return nil, err
	}
	managed := current(labelled, s)
	var changes []change
	listed := map[string]bool{}
	for _, someone := range people {
		id := SecretID(s.prefix, someone.subject)
		listed[id] = true
		found, err := planPerson(client, s, someone, id, managed[id], out)
		if err != nil {
			return nil, err
		}
		changes = append(changes, found...)
	}
	for _, have := range departed(labelled, managed, listed) {
		found, err := planDeparted(client, s, have, out)
		if err != nil {
			return nil, err
		}
		changes = append(changes, found...)
	}
	if !s.grantUsage {
		return changes, nil
	}
	found, err := planUsage(client, s, out)
	if err != nil || found == nil {
		return changes, err
	}
	return append(changes, *found), nil
}

// planPerson works out what a person in the list needs: their secret made, or its first version, bindings and versions
// put right.
func planPerson(client *gcp, s settings, someone person, id string, have *secret, out io.Writer) ([]change, error) {
	if have == nil {
		return planNew(client, s, someone, id, out)
	}
	if have.Annotations[annotationSubject] != someone.subject {
		return nil, fmt.Errorf("the secret %s should belong to %s but its %s annotation says otherwise; it is left alone. Look at it before running again", id, someone.email, annotationSubject)
	}
	var changes []change
	versions, err := client.versions(id)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		changes = append(changes, change{says: fmt.Sprintf("Add an empty keychain as the first version of %s (%s).", id, someone.email), do: func() error { return client.addVersion(id, emptyKeychain) }})
	}
	found, err := planBindings(client, s, someone, id, out)
	if err != nil {
		return nil, err
	}
	if found != nil {
		changes = append(changes, *found)
	}
	if found := planPrune(client, s, id, versions); found != nil {
		changes = append(changes, *found)
	}
	return changes, nil
}

// planNew makes the secret of a person who has none. One of that name without the label is someone else's and is
// never taken over.
func planNew(client *gcp, s settings, someone person, id string, out io.Writer) ([]change, error) {
	member := Member(s.pool, someone.subject)
	exists, err := client.secretExists(id)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("the secret %s (for %s) exists but was not made by this command for this deployment (no %s=%s and %s=%s labels); it is left alone. Look at it, then delete it or label it", id, someone.email, managedLabel, managedValue, deploymentLabel, s.deployment)
	}
	fmt.Fprintf(out, "new    %s: no secret yet\n", someone.email)
	says := fmt.Sprintf("Create the keychain secret of %s: %s\n    with an empty keychain as its first version, and grant %s\n    to %s on this secret only.", someone.email, id, strings.Join(s.roles, " and "), member)
	return []change{{says: says, do: func() error {
		if err := client.createSecret(id, someone); err != nil {
			return err
		}
		if err := client.addVersion(id, emptyKeychain); err != nil {
			return err
		}
		p, err := client.secretPolicy(client.secretURL(id))
		if err != nil {
			return err
		}
		// Made a moment ago, but someone may have granted themselves a role on it since.
		want := s.keychainRoles(member)
		if others := want.others(p); len(others) > 0 {
			return squatted(s, id, someone, others)
		}
		next, _, _ := wantedPolicy(p, want)
		return client.setSecretPolicy(client.secretURL(id), next)
	}}}, nil
}

// planBindings sets the keychain roles on a person's secret to exactly that person, when they are not; nil when they
// are.
func planBindings(client *gcp, s settings, someone person, id string, out io.Writer) (*change, error) {
	member := Member(s.pool, someone.subject)
	p, err := client.secretPolicy(client.secretURL(id))
	if err != nil {
		return nil, err
	}
	want := s.keychainRoles(member)
	if others := want.others(p); len(others) > 0 {
		return nil, squatted(s, id, someone, others)
	}
	next, removed, added := wantedPolicy(p, want)
	warnConditional(out, id, next, s.roles)
	if len(removed) == 0 && len(added) == 0 {
		fmt.Fprintf(out, "ok     %s: %s\n", someone.email, id)
		return nil, nil
	}
	fmt.Fprintf(out, "drift  %s: %s\n", someone.email, id)
	says := fmt.Sprintf("Set the keychain roles on %s (%s) to exactly %s.", id, someone.email, member)
	for _, line := range added {
		says += "\n    add:    " + line
	}
	for _, line := range removed {
		says += "\n    remove: " + line
	}
	return &change{says: says, removes: len(removed) > 0, do: func() error { return client.setSecretPolicy(client.secretURL(id), next) }}, nil
}

// planDeparted takes the keychain roles away on a managed secret the relay does not read for anyone in the list: a
// departed person's, or one under another prefix or in another location. Only a departed person's secret under the
// current prefix and location is deleted (-delete-departed): another one may be where a person's keychain still is,
// should the setting be changed back.
func planDeparted(client *gcp, s settings, have *secret, out io.Writer) ([]change, error) {
	id, email, why := have.id(), have.Annotations[annotationEmail], "not in the list"
	if email == "" {
		email = "an unknown person"
	}
	if !have.here || !s.ownID(id) {
		id, why = have.Name, "under another -secret-prefix or -location; the relay no longer reads it"
	} else if s.deleteDeparted {
		fmt.Fprintf(out, "gone   %s: %s is not in the list; the secret is deleted\n", email, id)
		return []change{{says: fmt.Sprintf("Delete the secret %s of %s, with every version: their keychain is gone for good.", id, email), removes: true, do: func() error { return client.deleteSecret(have.at) }}}, nil
	}
	p, err := client.secretPolicy(have.at)
	if err != nil {
		return nil, err
	}
	next, removed, _ := wantedPolicy(p, s.keychainRoles(""))
	warnConditional(out, id, next, s.roles)
	if len(removed) == 0 {
		fmt.Fprintf(out, "gone   %s: %s has no keychain bindings left (its data is kept)\n", email, id)
		return nil, nil
	}
	fmt.Fprintf(out, "gone   %s: %s is %s\n", email, id, why)
	says := fmt.Sprintf("Take away the keychain roles on %s of %s (%s). The secret and its data are kept.", id, email, why)
	for _, line := range removed {
		says += "\n    remove: " + line
	}
	return []change{{says: says, removes: true, do: func() error { return client.setSecretPolicy(have.at, next) }}}, nil
}

// planPrune destroys the versions beyond the newest s.prune that are not destroyed yet; the newest is never touched.
func planPrune(client *gcp, s settings, id string, versions []version) *change {
	if s.prune == 0 {
		return nil
	}
	var live []int
	for _, v := range versions {
		if v.State == "ENABLED" || v.State == "DISABLED" {
			live = append(live, v.number())
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(live)))
	if len(live) <= s.prune {
		return nil
	}
	old := live[s.prune:]
	return &change{says: fmt.Sprintf("Destroy %d old version(s) of %s, keeping the newest %d: %v.", len(old), id, s.prune, old), do: func() error {
		for _, number := range old {
			if err := client.destroyVersion(id, number); err != nil {
				return err
			}
		}
		return nil
	}}
}

func planUsage(client *gcp, s settings, out io.Writer) (*change, error) {
	p, err := client.projectPolicy(s.quotaProject)
	if err != nil {
		return nil, err
	}
	members := poolMembers(s.pool)
	for _, b := range p.Bindings {
		if b.Role == usageRole && len(b.Condition) == 0 && slices.Contains(b.Members, members) {
			fmt.Fprintf(out, "usage  %s already lets the pool use its services: nothing to do\n", s.quotaProject)
			return nil, nil
		}
	}
	fmt.Fprintf(out, "usage  %s does not let the pool use its services\n", s.quotaProject)
	return &change{says: fmt.Sprintf("Grant %s on the project %s to %s (the page's STS exchange bills its calls there).", usageRole, s.quotaProject, members), do: func() error {
		// Read again right before the write: the etag makes a concurrent change fail instead of being overwritten.
		p, err := client.projectPolicy(s.quotaProject)
		if err != nil {
			return err
		}
		return client.setProjectPolicy(s.quotaProject, withMember(p, usageRole, members))
	}}, nil
}

// policy is an IAM allow policy as the APIs return it. setIamPolicy without an update mask changes bindings and etag
// only, so audit configs are never touched.
type policy struct {
	Version  int       `json:"version,omitempty"`
	Etag     string    `json:"etag,omitempty"`
	Bindings []binding `json:"bindings,omitempty"`
}

type binding struct {
	Role      string          `json:"role"`
	Members   []string        `json:"members"`
	Condition json.RawMessage `json:"condition,omitempty"`
}

// keychainRoles is what a managed secret's policy may grant: `member` (none when "") the roles of -roles; nobody else
// a role of -roles; and no principal of the workforce pool any other role (one of an earlier -roles, a Secret Manager
// role added by hand, anything), nor any role under a condition (this command never grants one). Other members of
// other roles (administrators' groups) are left as they are, and so are other members of conditional bindings.
type keychainRoles struct {
	roles  []string
	member string
	// pool starts every identifier of a principal of the workforce pool.
	pool string
}

func (s settings) keychainRoles(member string) keychainRoles {
	return keychainRoles{roles: s.roles, member: member, pool: "//iam.googleapis.com/locations/global/workforcePools/" + s.pool + "/"}
}

// keeps: whether member stays in an unconditional binding of role.
func (k keychainRoles) keeps(role, member string) bool {
	if slices.Contains(k.roles, role) {
		return k.member != "" && member == k.member
	}
	return !strings.Contains(member, k.pool)
}

// wantedPolicy is the policy with each unconditional binding holding only the members `want` keeps, no principal of
// the pool in a conditional binding, and the person's grants of -roles added. It says which grants it removes and
// which it adds: removed are everyone else's roles of -roles on the secret, and any grant to a principal of the pool
// that is not the person's -roles (a role of an earlier -roles, a Secret Manager role added by hand, someone else's, a
// conditional one), so that changing -roles, or a person leaving, leaves no grant of theirs behind.
func wantedPolicy(p policy, want keychainRoles) (next policy, removed, added []string) {
	next = policy{Version: p.Version, Etag: p.Etag}
	had := map[string]bool{}
	for _, b := range p.Bindings {
		if len(b.Condition) != 0 {
			kept, gone := want.conditional(b)
			removed = append(removed, gone...)
			if len(kept) > 0 {
				next.Bindings = append(next.Bindings, binding{Role: b.Role, Members: kept, Condition: b.Condition})
			}
			continue
		}
		kept, gone := splitMembers(b, want, had)
		removed = append(removed, gone...)
		if len(kept) > 0 && !slices.Contains(want.roles, b.Role) {
			next.Bindings = append(next.Bindings, binding{Role: b.Role, Members: kept})
		}
	}
	if want.member != "" {
		for _, role := range want.roles {
			next.Bindings = append(next.Bindings, binding{Role: role, Members: []string{want.member}})
			if !had[role] {
				added = append(added, role+" "+want.member)
			}
		}
	}
	sort.Strings(removed)
	return next, removed, added
}

// squatted is the refusal to give a person a secret that grants something to someone outside the pool.
func squatted(s settings, id string, someone person, others []string) error {
	return fmt.Errorf("the secret %s (for %s) also grants %s to someone who is not of the pool %s; its person is not given it while that holds. Someone may have made the secret before them to read their keychain: look at it, remove those grants (administer the secrets at the project instead) or delete it, and run again", id, someone.email, strings.Join(others, ", "), s.pool)
}

// others are the grants of a policy, "<role> <member>", to anyone who is not a principal of the pool: on a person's
// own secret there must be none, or whoever has them reads that person's keychain.
func (k keychainRoles) others(p policy) []string {
	var found []string
	for _, b := range p.Bindings {
		for _, m := range b.Members {
			if !strings.Contains(m, k.pool) {
				found = append(found, b.Role+" "+m)
			}
		}
	}
	sort.Strings(found)
	return found
}

// conditional is the members of a conditional binding that stay (all but the pool's principals), and "<role> <member>
// (under a condition)" for each that goes.
func (k keychainRoles) conditional(b binding) (kept, gone []string) {
	for _, m := range b.Members {
		if strings.Contains(m, k.pool) {
			gone = append(gone, b.Role+" "+m+" (under a condition)")
		} else {
			kept = append(kept, m)
		}
	}
	return kept, gone
}

// splitMembers is the members of a binding that stay, and "<role> <member>" for each that goes; had records the role
// when the person is in it.
func splitMembers(b binding, want keychainRoles, had map[string]bool) (kept, gone []string) {
	for _, m := range b.Members {
		switch {
		case want.keeps(b.Role, m) && m == want.member:
			had[b.Role] = true
		case want.keeps(b.Role, m):
			kept = append(kept, m)
		default:
			gone = append(gone, b.Role+" "+m)
		}
	}
	return kept, gone
}

// warnConditional says when a keychain role is still granted under a condition once the pool's principals are taken out
// of it (to an administrators' group, say): it is left alone, but someone may reach the secret through it.
func warnConditional(out io.Writer, id string, p policy, roles []string) {
	for _, b := range p.Bindings {
		if slices.Contains(roles, b.Role) && len(b.Condition) != 0 {
			fmt.Fprintf(out, "warn   %s grants %s under a condition to %s; this command leaves conditional bindings alone\n", id, b.Role, strings.Join(b.Members, ", "))
		}
	}
}

// withMember adds member to the unconditional binding of role, or a new binding.
func withMember(p policy, role, member string) policy {
	next := policy{Version: p.Version, Etag: p.Etag}
	done := false
	for _, b := range p.Bindings {
		if b.Role == role && len(b.Condition) == 0 && !done {
			b.Members = append(append([]string{}, b.Members...), member)
			done = true
		}
		next.Bindings = append(next.Bindings, b)
	}
	if !done {
		next.Bindings = append(next.Bindings, binding{Role: role, Members: []string{member}})
	}
	return next
}

// secret is the part of a Secret Manager secret the command reads, and where it was found.
type secret struct {
	Name        string            `json:"name"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	// at is the secret's address; here, whether it is in the location of -location (global when empty).
	at   string
	here bool
}

func (s secret) id() string { return s.Name[strings.LastIndexByte(s.Name, '/')+1:] }

type version struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

func (v version) number() int {
	number, _ := strconv.Atoi(v.Name[strings.LastIndexByte(v.Name, '/')+1:])
	return number
}

// gcp is the few requests the command makes, with the operator's token.
type gcp struct {
	s      settings
	client *http.Client
	// parent is projects/<p> or projects/<p>/locations/<l>.
	parent, secrets string
}

func newClient(s settings) *gcp {
	parent := s.projectName()
	if s.location != "" {
		parent += "/locations/" + s.location
	}
	return &gcp{s: s, parent: parent, secrets: secretManagerEndpoint(s.location) + "/v1/", client: &http.Client{
		Timeout: 30 * time.Second,
		// A redirect is never followed: the token would go with it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// apiError is Google's error answer: {"error":{"code","message","status"}}.
type apiError struct {
	doing, status, message string
	code                   int
}

func (e *apiError) Error() string {
	if e.code == http.StatusForbidden {
		return fmt.Sprintf("%s: permission denied (403 %s); your account may not do this: %s", e.doing, e.status, e.message)
	}
	return fmt.Sprintf("%s: %s (%d %s)", e.doing, e.message, e.code, e.status)
}

// call makes one request and decodes a 200 answer into `into` (when not nil).
func (g *gcp) call(doing, method, address string, body, into any) error {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, address, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.s.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := g.client.Do(req)
	if err != nil {
		// The error names the address, never a header.
		return fmt.Errorf("%s: Google could not be reached: %w", doing, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%s: reading the answer: %w", doing, err)
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return fmt.Errorf("%s: Google answered with a redirect to %s; not followed", doing, response.Header.Get("Location"))
	}
	if response.StatusCode != http.StatusOK {
		var answer struct {
			Error struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
				Status  string `json:"status"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &answer)
		return &apiError{doing: doing, code: response.StatusCode, status: answer.Error.Status, message: answer.Error.Message}
	}
	if into != nil {
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("%s: the answer is not what was expected: %w", doing, err)
		}
	}
	return nil
}

func notFound(err error) bool {
	var api *apiError
	return errors.As(err, &api) && api.code == http.StatusNotFound
}

func (g *gcp) secretURL(id string) string { return g.secrets + g.parent + "/secrets/" + id }

// managedSecrets lists the secrets with the managed label, whatever their prefix, globally and in every location
// Secret Manager has: a secret made under another -secret-prefix or -location is one the relay no longer reads.
func (g *gcp) managedSecrets() ([]*secret, error) {
	locations, err := g.locations()
	if err != nil {
		return nil, err
	}
	found, err := g.labelled("", g.s.projectName())
	if err != nil {
		return nil, err
	}
	for _, location := range locations {
		more, err := g.labelled(location, g.s.projectName()+"/locations/"+location)
		if err != nil {
			return nil, err
		}
		found = append(found, more...)
	}
	return g.s.ours(found)
}

// ours is the secrets of this deployment (-deployment) among the managed ones: another deployment's are left alone.
// One with no deployment label cannot be told apart, so nothing is done while there is one.
func (s settings) ours(managed []*secret) ([]*secret, error) {
	var found []*secret
	var unmarked []string
	for _, have := range managed {
		switch have.Labels[deploymentLabel] {
		case s.deployment:
			found = append(found, have)
		case "":
			unmarked = append(unmarked, have.Name)
		}
	}
	if len(unmarked) > 0 {
		sort.Strings(unmarked)
		return nil, fmt.Errorf("%d secret(s) carry %s=%s but no %s label, so whose deployment they are cannot be told; nothing was changed. Label each with its deployment's name (the -deployment it is run with), e.g. gcloud secrets update <id> --update-labels=%s=%s, then run again: %s",
			len(unmarked), managedLabel, managedValue, deploymentLabel, deploymentLabel, s.deployment, strings.Join(unmarked, ", "))
	}
	return found, nil
}

// locations is every region Secret Manager has for the project, -location among them.
func (g *gcp) locations() ([]string, error) {
	found := []string{}
	if g.s.location != "" {
		found = append(found, g.s.location)
	}
	err := g.pages("listing Secret Manager's locations", secretManagerEndpoint("")+"/v1/"+g.s.projectName()+"/locations", url.Values{}, func(raw json.RawMessage) error {
		var page []struct {
			LocationID string `json:"locationId"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, location := range page {
			if regionPattern.MatchString(location.LocationID) && !slices.Contains(found, location.LocationID) {
				found = append(found, location.LocationID)
			}
		}
		return nil
	}, "locations")
	return found, err
}

// labelled lists the secrets of a parent (global, or in a location) with the managed label.
func (g *gcp) labelled(location, parent string) ([]*secret, error) {
	var found []*secret
	base := secretManagerEndpoint(location) + "/v1/" + parent + "/secrets"
	where := "globally"
	if location != "" {
		where = "in " + location
	}
	query := url.Values{"filter": {"labels." + managedLabel + "=" + managedValue}}
	err := g.pages("listing the keychain secrets "+where, base, query, func(raw json.RawMessage) error {
		var page []secret
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for index := range page {
			item := page[index]
			// The filter is the server's; the label is checked again here.
			if item.Labels[managedLabel] == managedValue {
				item.at, item.here = base+"/"+item.id(), location == g.s.location
				found = append(found, &item)
			}
		}
		return nil
	}, "secrets")
	return found, err
}

// pages GETs every page of a list, handing each page's `field` to take.
func (g *gcp) pages(doing, address string, query url.Values, take func(json.RawMessage) error, field string) error {
	query.Set("pageSize", "250")
	for {
		var page map[string]json.RawMessage
		if err := g.call(doing, http.MethodGet, address+"?"+query.Encode(), nil, &page); err != nil {
			return err
		}
		if raw, ok := page[field]; ok {
			if err := take(raw); err != nil {
				return fmt.Errorf("%s: the answer is not what was expected: %w", doing, err)
			}
		}
		var token string
		if raw, ok := page["nextPageToken"]; ok {
			_ = json.Unmarshal(raw, &token)
		}
		if token == "" {
			return nil
		}
		query.Set("pageToken", token)
	}
}

// checkCustomRoles reads each custom role of -roles and refuses one that holds more than the keychain needs, or is
// deleted: the person gets that role on their secret.
func (g *gcp) checkCustomRoles() error {
	for _, role := range g.s.roles {
		if slices.Contains(predefinedRoles, role) {
			continue
		}
		var found struct {
			IncludedPermissions []string `json:"includedPermissions"`
			Deleted             bool     `json:"deleted"`
		}
		if err := g.call("reading the custom role "+role, http.MethodGet, iamEndpoint+"/v1/"+role, nil, &found); err != nil {
			return err
		}
		if found.Deleted {
			return fmt.Errorf("the custom role %s is deleted", role)
		}
		for _, permission := range found.IncludedPermissions {
			if !slices.Contains(customRolePermissions, permission) {
				return fmt.Errorf("the custom role %s holds %s; a keychain role may hold only %s", role, permission, strings.Join(customRolePermissions, " and "))
			}
		}
	}
	return nil
}

func (g *gcp) secretExists(id string) (bool, error) {
	err := g.call("reading the secret "+id, http.MethodGet, g.secretURL(id), nil, nil)
	if notFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (g *gcp) createSecret(id string, someone person) error {
	body := map[string]any{
		"labels":      map[string]string{managedLabel: managedValue, deploymentLabel: g.s.deployment},
		"annotations": map[string]string{annotationSubject: someone.subject, annotationEmail: someone.email},
	}
	if g.s.location == "" {
		body["replication"] = map[string]any{"automatic": map[string]any{}}
	}
	return g.call("creating the secret "+id, http.MethodPost, g.secrets+g.parent+"/secrets?secretId="+url.QueryEscape(id), body, nil)
}

// addVersion adds a version; the text is the empty keychain, never anyone's data.
func (g *gcp) addVersion(id, text string) error {
	data := []byte(text)
	checksum := crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli))
	body := map[string]any{"payload": map[string]string{"data": base64.StdEncoding.EncodeToString(data), "dataCrc32c": strconv.FormatUint(uint64(checksum), 10)}}
	return g.call("adding the first version of "+id, http.MethodPost, g.secretURL(id)+":addVersion", body, nil)
}

// versions lists a secret's versions: names and states only (listing never returns a payload).
func (g *gcp) versions(id string) ([]version, error) {
	var all []version
	token := ""
	for {
		query := url.Values{"pageSize": {"250"}}
		if token != "" {
			query.Set("pageToken", token)
		}
		var page struct {
			Versions      []version `json:"versions"`
			NextPageToken string    `json:"nextPageToken"`
		}
		if err := g.call("listing the versions of "+id, http.MethodGet, g.secretURL(id)+"/versions?"+query.Encode(), nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Versions...)
		if page.NextPageToken == "" {
			return all, nil
		}
		token = page.NextPageToken
	}
}

func (g *gcp) destroyVersion(id string, number int) error {
	return g.call(fmt.Sprintf("destroying version %d of %s", number, id), http.MethodPost, fmt.Sprintf("%s/versions/%d:destroy", g.secretURL(id), number), map[string]any{}, nil)
}

func (g *gcp) deleteSecret(address string) error {
	return g.call("deleting the secret "+nameIn(address), http.MethodDelete, address, nil, nil)
}

func (g *gcp) secretPolicy(address string) (policy, error) {
	var p policy
	err := g.call("reading the access policy of "+nameIn(address), http.MethodGet, address+":getIamPolicy?options.requestedPolicyVersion=3", nil, &p)
	return p, err
}

// setSecretPolicy writes the policy with the etag that was read: a policy changed meanwhile is refused (409/412),
// never overwritten.
func (g *gcp) setSecretPolicy(address string, p policy) error {
	return g.call("writing the access policy of "+nameIn(address), http.MethodPost, address+":setIamPolicy", map[string]any{"policy": p}, nil)
}

// nameIn is the resource name in a secret's address (projects/…/secrets/<id>).
func nameIn(address string) string {
	_, name, _ := strings.Cut(address, "/v1/")
	return name
}

func (g *gcp) projectPolicy(project string) (policy, error) {
	var p policy
	err := g.call("reading the access policy of the project "+project, http.MethodPost, resourceManagerEndpoint+"/v1/projects/"+project+":getIamPolicy", map[string]any{"options": map[string]int{"requestedPolicyVersion": 3}}, &p)
	return p, err
}

func (g *gcp) setProjectPolicy(project string, p policy) error {
	return g.call("writing the access policy of the project "+project, http.MethodPost, resourceManagerEndpoint+"/v1/projects/"+project+":setIamPolicy", map[string]any{"policy": p}, nil)
}
