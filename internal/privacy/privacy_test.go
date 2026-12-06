package privacy

import "testing"

func TestParse(t *testing.T) {
	cases := map[string]ClientAddress{"": Full, "full": Full, " FULL ": Full, "truncated": Truncated, "Off": Off}
	for value, want := range cases {
		if got, ok := Parse(value); !ok || got != want {
			t.Errorf("Parse(%q) = %v, %v; want %v", value, got, ok, want)
		}
	}
	for _, value := range []string{"none", "partial", "24", "true"} {
		if _, ok := Parse(value); ok {
			t.Errorf("Parse(%q) is ok", value)
		}
	}
}

// The addresses the tests cut.
const (
	v4 = "192.0.2.77"
	v6 = "2001:db8:5:6::7"
)

func TestApply(t *testing.T) {
	cases := []struct {
		mode    ClientAddress
		address string
		want    string
	}{
		{Full, v4, v4},
		{Full, v6, v6},
		{Truncated, v4, "192.0.2.0/24"},
		{Truncated, "::ffff:192.0.2.77", "192.0.2.0/24"},
		{Truncated, v6, "2001:db8:5::/48"},
		{Truncated, "fe80::1%eth0", "fe80::/48"},
		{Truncated, "not an address", ""},
		{Truncated, "", ""},
		{Off, v4, ""},
		{Off, v6, ""},
	}
	for _, c := range cases {
		if got := c.mode.Apply(c.address); got != c.want {
			t.Errorf("%v.Apply(%q) = %q, want %q", c.mode, c.address, got, c.want)
		}
	}
}

func TestString(t *testing.T) {
	for _, mode := range []ClientAddress{Full, Truncated, Off} {
		if parsed, _ := Parse(mode.String()); parsed != mode {
			t.Errorf("%v does not read back", mode)
		}
	}
}
