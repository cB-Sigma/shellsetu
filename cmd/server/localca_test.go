package main

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
)

// fullLocalCA is a local CA's settings with every field set, to a value no other field has.
func fullLocalCA() *config.LocalCA {
	return &config.LocalCA{
		KeySource: config.KeySourceAWS, KeyRef: "arn:aws:kms:eu-west-1:000000000000:key/test", KeyFile: "/run/secrets/ca_key",
		Key: config.CAKey{}, TTL: 7 * time.Minute, Principals: []string{"deploy", "ops"}, UserPrincipal: true,
		UserDomain: "example.test", VerifiedEmail: true, TrustUserClaim: true, DenyUsers: []string{"backup"},
		RequiredClaim: config.RequiredClaim{Name: "roles", Value: "ssh"}, Extensions: []string{"permit-pty", "permit-port-forwarding"},
		SourceAddress: "10.0.0.1/32",
	}
}

// TestEveryLocalCASettingReachesTheSigner checks that each of the local CA's settings gets from the configuration to
// the signer's options and the sign-in's kept claims: a field dropped on the way fails here. Some fail open when
// dropped (VerifiedEmail, RequiredClaim), so the wiring is tested field by field.
func TestEveryLocalCASettingReachesTheSigner(t *testing.T) {
	local := fullLocalCA()
	options := localOptions(local)
	cases := []struct {
		field     string
		got, want any
	}{
		{"KeyFile", options.KeyFile, local.KeyFile},
		{"TTL", options.TTL, local.TTL},
		{"Principals", options.Principals, local.Principals},
		{"UserPrincipal", options.UserPrincipal, local.UserPrincipal},
		{"UserDomain", options.UserDomain, local.UserDomain},
		{"VerifiedEmail", options.VerifiedEmail, local.VerifiedEmail},
		{"DenyUsers", options.DenyUsers, local.DenyUsers},
		{"RequiredClaim", options.RequiredClaim, certs.RequiredClaim{Name: "roles", Value: "ssh"}},
		{"Extensions", options.Extensions, local.Extensions},
		{"SourceAddress", options.SourceAddress, local.SourceAddress},
		{"KeepClaims", keepClaims(local), []string{"roles"}},
		{"oidc.Options.KeepClaims", signInOptions(config.Access{LocalCA: local}).KeepClaims, []string{"roles"}},
	}
	tested := map[string]bool{}
	for _, c := range cases {
		tested[c.field] = true
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.field, c.got, c.want)
		}
	}

	// A field added to LocalOptions must be added here too: the key and the test hooks are set elsewhere.
	setElsewhere := []string{"Signer", "Source", "Now", "Random"}
	optionsType := reflect.TypeOf(options)
	for i := range optionsType.NumField() {
		name := optionsType.Field(i).Name
		if !tested[name] && !slices.Contains(setElsewhere, name) {
			t.Errorf("LocalOptions.%s is not tested here", name)
		}
	}
	// And every setting is set above, so none is zero by chance.
	settings := reflect.ValueOf(*local)
	for i := range settings.NumField() {
		if name := settings.Type().Field(i).Name; name != "Key" && settings.Field(i).IsZero() {
			t.Errorf("fullLocalCA leaves %s unset", name)
		}
	}
}

// TestKeepClaimsOnlyForARequiredClaim checks the sign-in keeps no claim without a local CA or a required claim.
func TestKeepClaimsOnlyForARequiredClaim(t *testing.T) {
	if got := keepClaims(nil); got != nil {
		t.Errorf("without a local CA: %v", got)
	}
	if got := keepClaims(&config.LocalCA{}); got != nil {
		t.Errorf("without a required claim: %v", got)
	}
}
