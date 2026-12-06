package remote

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

const testPassword = "correct horse"

func openTestAccount(t *testing.T, world *clitest.World) *Account {
	t.Helper()
	account, err := Open(context.Background(), Options{Server: world.Relay, Dir: world.Dir, Store: signin.NewStore(world.Dir), Kind: relayclient.KindCLI})
	if err != nil {
		t.Fatal(err)
	}
	return account
}

func trustNew(string, sshclient.HostKey, Verdict, *KnownHost) bool { return true }

// A server that wants a password gets it through the prompt, inside the SSH connection; the ticket names no
// certificate.
func TestAPasswordLoginThroughTheRelay(t *testing.T) {
	world := clitest.New(t, clitest.Options{Password: testPassword})
	world.SignIn(t)
	account := openTestAccount(t, world)
	target, err := account.Find(context.Background(), clitest.WebName)
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	request := Request{
		Target: target, Password: true, HostKeys: trustNew, Command: "echo in",
		Prompt: func(challenge sshclient.Challenge) ([]string, bool) {
			asked++
			return []string{testPassword}, challenge.Kind == sshclient.ChallengePassword
		},
	}
	result, err := account.Run(context.Background(), request, 1024, 10*time.Second)
	if err != nil || string(result.Stdout) != "in\n" || result.ExitCode == nil || *result.ExitCode != 0 || asked != 1 {
		t.Fatalf("result %+v, asked %d: %v", result, asked, err)
	}
	sessions := world.AccessService.Sessions()
	if len(sessions) != 1 || sessions[0].CertificateSerial != "" || sessions[0].ClientKind != relayclient.KindCLI {
		t.Errorf("recorded: %+v", sessions)
	}
	if world.Vault.Counts().Signed != 0 {
		t.Error("a certificate was signed for a password login")
	}
}

// A token about to expire is renewed with the refresh token before it is shown, and the renewal is kept.
func TestATokenNearExpiryIsRenewedAndKept(t *testing.T) {
	world := clitest.New(t)
	session := world.SignIn(t)
	account := openTestAccount(t, world)
	account.now = func() time.Time { return session.Expiry.Add(-time.Minute) }
	if _, err := account.Relay.Targets(context.Background()); err != nil {
		t.Fatal(err)
	}
	if world.Issuer.Count("refresh") != 1 {
		t.Errorf("refreshes: %d", world.Issuer.Count("refresh"))
	}
	kept, err := signin.NewStore(world.Dir).Load(world.Relay)
	if err != nil || kept.RefreshToken == session.RefreshToken || kept.IDToken == session.IDToken {
		t.Errorf("the renewal was not kept: %v", err)
	}
}

func TestFindByNameIDOrAddress(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	account := openTestAccount(t, world)
	for _, name := range []string{"web-1", "WEB-1", "peer-1", "100.64.0.10"} {
		if target, err := account.Find(context.Background(), name); err != nil || target.ID != clitest.WebID {
			t.Errorf("%s: %+v %v", name, target, err)
		}
	}
	// The relay allows no personal connections here: an address that is no listed server is unknown.
	if _, err := account.Find(context.Background(), "192.0.2.7"); err == nil {
		t.Error("an unlisted address was found")
	}
}

// A listed server on another port is found by its name or its host:port, and shown with its port.
func TestFindAServerOnAnotherPort(t *testing.T) {
	world := clitest.New(t)
	world.AccessService.Targets = append(world.AccessService.Targets, devauth.AccessServiceTarget{ID: "peer-alt", Name: "alt-1", Host: "100.64.0.12", Port: 2222, Kind: "PEER"})
	world.SignIn(t)
	account := openTestAccount(t, world)
	for _, name := range []string{"alt-1", "peer-alt", "100.64.0.12:2222"} {
		target, err := account.Find(context.Background(), name)
		if err != nil || target.ID != "peer-alt" || target.Port != 2222 || target.Address() != "100.64.0.12:2222" || knownHostsKey(target) != "[alt-1]:2222" {
			t.Errorf("%s: %+v %v", name, target, err)
		}
	}
	if _, err := account.Find(context.Background(), "100.64.0.12"); err == nil {
		t.Error("the server was found on port 22, where it is not listed")
	}
}

// A listed server's name or ID followed by a port, or FindOn's port, is that server on a port of the person's
// choosing; its host key is kept as "[name]:port"; a port that is not one, or two that differ, are refused.
func TestFindAListedServerOnAChosenPort(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	account := openTestAccount(t, world)
	want := relayclient.Target{ID: clitest.WebID, Name: clitest.WebName, Host: "100.64.0.10", Port: 2222, PortChosen: true}
	for _, found := range []func() (relayclient.Target, error){
		func() (relayclient.Target, error) { return account.Find(context.Background(), "web-1:2222") },
		func() (relayclient.Target, error) { return account.Find(context.Background(), "PEER-1:2222") },
		func() (relayclient.Target, error) { return account.FindOn(context.Background(), "web-1", 2222) },
		func() (relayclient.Target, error) { return account.FindOn(context.Background(), "web-1:2222", 2222) },
	} {
		if got, err := found(); err != nil || got != want || knownHostsKey(got) != "[web-1]:2222" || got.ChosenPort() != 2222 {
			t.Errorf("%+v %v; want %+v", got, err, want)
		}
	}
	if got, err := account.Find(context.Background(), "web-1:22"); err != nil || got.PortChosen || got.ChosenPort() != 0 {
		t.Errorf("its own port written out: %+v %v", got, err)
	}
	for _, name := range []string{"web-1:022", "web-1:0", "web-1:65536", "web-1:", "100.64.0.10:2222"} {
		if got, err := account.Find(context.Background(), name); err == nil {
			t.Errorf("%s: found %+v", name, got)
		}
	}
	if got, err := account.FindOn(context.Background(), "web-1:2222", 2200); err == nil {
		t.Errorf("two ports: found %+v", got)
	}
}

// A port chosen for a listed server is dialled: the ticket and the session report carry it, and its host key is
// asked about under "[name]:port".
func TestAChosenPortIsOpened(t *testing.T) {
	world := clitest.New(t, clitest.Options{Password: testPassword})
	world.SignIn(t)
	account := openTestAccount(t, world)
	target, err := account.Find(context.Background(), "web-1:2201")
	if err != nil {
		t.Fatal(err)
	}
	asked := ""
	request := Request{
		Target: target, Password: true, Command: "true",
		HostKeys: func(name string, _ sshclient.HostKey, _ Verdict, _ *KnownHost) bool {
			asked = name
			return true
		},
		Prompt: func(sshclient.Challenge) ([]string, bool) { return []string{testPassword}, true },
	}
	if _, err := account.Run(context.Background(), request, 1024, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if sessions := world.AccessService.Sessions(); len(sessions) != 1 || sessions[0].Port != 2201 || asked != "[web-1]:2201" {
		t.Errorf("recorded %+v, asked about %q", sessions, asked)
	}
}

// With -p an address is opened on that port; a port written in it must agree.
func TestFindOnAnAddress(t *testing.T) {
	world := clitest.New(t, clitest.Options{PersonalNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	world.SignIn(t)
	account := openTestAccount(t, world)
	want := relayclient.Target{ID: "addr:192.0.2.7:2222", Name: "192.0.2.7", Host: "192.0.2.7", Port: 2222}
	for _, name := range []string{"192.0.2.7", "192.0.2.7:22", "192.0.2.7:2222"} {
		if got, err := account.FindOn(context.Background(), name, 2222); err != nil || got != want {
			t.Errorf("%s -p 2222: %+v %v", name, got, err)
		}
	}
	if got, err := account.FindOn(context.Background(), "192.0.2.7:2200", 2222); err == nil {
		t.Errorf("two ports: %+v", got)
	}
}

// With personal connections an address may carry a port; port 22 written out is the address alone.
func TestFindAnAddressWithAPort(t *testing.T) {
	world := clitest.New(t, clitest.Options{PersonalNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}})
	world.SignIn(t)
	account := openTestAccount(t, world)
	cases := map[string]relayclient.Target{
		"192.0.2.7:2222":       {ID: "addr:192.0.2.7:2222", Name: "192.0.2.7", Host: "192.0.2.7", Port: 2222},
		"addr:192.0.2.7:2222":  {ID: "addr:192.0.2.7:2222", Name: "192.0.2.7", Host: "192.0.2.7", Port: 2222},
		"192.0.2.7:22":         {ID: "addr:192.0.2.7", Name: "192.0.2.7", Host: "192.0.2.7", Port: 22},
		"192.0.2.7":            {ID: "addr:192.0.2.7", Name: "192.0.2.7", Host: "192.0.2.7", Port: 22},
		"[2001:db8::7]:2200":   {ID: "addr:[2001:db8::7]:2200", Name: "2001:db8::7", Host: "2001:db8::7", Port: 2200},
		"[::ffff:192.0.2.7]:1": {ID: "addr:192.0.2.7:1", Name: "192.0.2.7", Host: "192.0.2.7", Port: 1},
	}
	for name, want := range cases {
		if got, err := account.Find(context.Background(), name); err != nil || got != want {
			t.Errorf("%s: %+v %v; want %+v", name, got, err, want)
		}
	}
	for _, name := range []string{"192.0.2.7:022", "192.0.2.7:0", "192.0.2.7:65536", "[192.0.2.7]:2222", "2001:db8::7:2200x"} {
		if got, err := account.Find(context.Background(), name); err == nil {
			t.Errorf("%s: found %+v", name, got)
		}
	}
}

// A host key is remembered by name and port: a server on another port (here the same sshd, as a relay could reach it
// on two ports) asks about its own key, and what was trusted for a server on port 22 under its name alone, as before
// ports existed, is still trusted without a question.
func TestHostKeysAreKeptPerPort(t *testing.T) {
	world := clitest.New(t, clitest.Options{Password: testPassword})
	world.AccessService.Targets = append(world.AccessService.Targets, devauth.AccessServiceTarget{ID: "peer-alt", Name: "alt-1", Host: "100.64.0.10", Port: 2222, Kind: "PEER"})
	world.SignIn(t)
	account := openTestAccount(t, world)
	asked := []string{}
	run := func(id string) {
		t.Helper()
		target, err := account.Find(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		request := Request{
			Target: target, Password: true, Command: "true",
			HostKeys: func(name string, _ sshclient.HostKey, verdict Verdict, _ *KnownHost) bool {
				asked = append(asked, name+" "+string(verdict))
				return true
			},
			Prompt: func(sshclient.Challenge) ([]string, bool) { return []string{testPassword}, true },
		}
		if _, err := account.Run(context.Background(), request, 1024, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	run(clitest.WebID)
	run(clitest.WebID)
	run("peer-alt")
	if want := []string{clitest.WebName + " new", "[alt-1]:2222 new"}; strings.Join(asked, ",") != strings.Join(want, ",") {
		t.Errorf("asked about %q, want %q", asked, want)
	}
}

// knownHostsKey is the name a target's host key is kept under.
func knownHostsKey(target relayclient.Target) string {
	return target.KnownHostsKeys().Key
}

// The names host keys are kept under cannot stand for one another: a listed name with brackets or a colon is
// escaped, and a personal connection is kept under its "addr:" ID, its port 22 name read for what was kept before.
func TestKnownHostsKeysCannotCollide(t *testing.T) {
	cases := []struct {
		target      relayclient.Target
		key, legacy string
	}{
		{relayclient.Target{ID: "web", Name: "web"}, "web", ""},
		{relayclient.Target{ID: "web", Name: "web", Port: 2222}, "[web]:2222", ""},
		{relayclient.Target{ID: "odd", Name: "[web]:2222"}, "%5Bweb%5D%3A2222", "[web]:2222"},
		{relayclient.Target{ID: "odd", Name: "addr:192.0.2.7"}, "addr%3A192.0.2.7", "addr:192.0.2.7"},
		{relayclient.Target{ID: "odd", Name: "100%"}, "100%25", "100%"},
		{relayclient.Target{ID: "odd", Name: "a:b", Port: 2222}, "[a%3Ab]:2222", ""},
		{relayclient.Target{ID: "addr:192.0.2.7", Name: "192.0.2.7", Host: "192.0.2.7"}, "addr:192.0.2.7", "192.0.2.7"},
		{relayclient.Target{ID: "addr:192.0.2.7:2222", Name: "192.0.2.7", Host: "192.0.2.7", Port: 2222}, "addr:192.0.2.7:2222", ""},
		{relayclient.Target{ID: "addr:[2001:db8::7]:2222", Name: "2001:db8::7", Host: "2001:db8::7", Port: 2222}, "addr:[2001:db8::7]:2222", ""},
	}
	for _, c := range cases {
		names := c.target.KnownHostsKeys()
		if names.Key != c.key || names.Legacy != c.legacy || names.LegacyIsThisServer == relayclient.IsPersonal(c.target) {
			t.Errorf("%+v: %+v, want %q %q", c.target, names, c.key, c.legacy)
		}
	}
}

// A personal connection's key trusted before ports existed (under its address, on port 22) is still trusted, without
// a question, and is kept under its ID from then on.
func TestAPersonalHostKeyFromBeforePortsIsKept(t *testing.T) {
	world := clitest.New(t, clitest.Options{Password: testPassword, PersonalNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	world.SignIn(t)
	account := openTestAccount(t, world)
	target, err := account.Find(context.Background(), "192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	request := Request{
		Target: target, Password: true, Command: "true",
		HostKeys: func(string, sshclient.HostKey, Verdict, *KnownHost) bool { asked++; return true },
		Prompt:   func(sshclient.Challenge) ([]string, bool) { return []string{testPassword}, true },
	}
	if _, err := account.Run(context.Background(), request, 1024, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	// Move what was kept to where it was kept before ports.
	verdict, known, err := account.KnownHosts.Check("addr:192.0.2.7", sshclient.HostKey{})
	if err != nil || verdict == VerdictNew || known == nil {
		t.Fatalf("not kept under the ID: %s %v", verdict, err)
	}
	removed, _ := account.KnownHosts.Forget("addr:192.0.2.7")
	key := sshclient.HostKey{Type: known.Type, Fingerprint: known.Fingerprint, PublicKey: known.PublicKey}
	if !removed || account.KnownHosts.Trust("192.0.2.7", key) != nil {
		t.Fatal("could not set the old entry up")
	}
	if _, err := account.Run(context.Background(), request, 1024, 10*time.Second); err != nil || asked != 1 {
		t.Fatalf("asked %d times: %v", asked, err)
	}
	if verdict, _, _ := account.KnownHosts.Check("addr:192.0.2.7", key); verdict != VerdictTrusted {
		t.Errorf("not kept under the ID afterwards: %s", verdict)
	}
	if verdict, _, _ := account.KnownHosts.Check("192.0.2.7", key); verdict != VerdictNew {
		t.Errorf("the old entry is still there: %s", verdict)
	}

	// Under the old name, a key that is not this server's (a listed server called so) is neither trusted nor taken
	// for a changed key: the server is new.
	_, _ = account.KnownHosts.Forget("addr:192.0.2.7")
	other := sshclient.HostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:someone-else", PublicKey: "x"}
	if account.KnownHosts.Trust("192.0.2.7", other) != nil {
		t.Fatal("could not set the other entry up")
	}
	verdicts := []Verdict{}
	request.HostKeys = func(_ string, _ sshclient.HostKey, verdict Verdict, _ *KnownHost) bool {
		verdicts = append(verdicts, verdict)
		return true
	}
	if _, err := account.Run(context.Background(), request, 1024, 10*time.Second); err != nil || len(verdicts) != 1 || verdicts[0] != VerdictNew {
		t.Errorf("verdicts %v: %v", verdicts, err)
	}
}
