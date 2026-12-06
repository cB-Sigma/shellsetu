package sshaddr

import (
	"net/netip"
	"testing"
)

func TestParsePortReadsOneFormOnly(t *testing.T) {
	good := map[string]int{"1": 1, "22": 22, "2222": 2222, "65535": 65535}
	for text, want := range good {
		if got, ok := ParsePort(text); !ok || got != want {
			t.Errorf("ParsePort(%q) = %d, %v; want %d", text, got, ok, want)
		}
	}
	for _, text := range []string{"", "0", "022", "00022", "65536", "99999", "123456", "+22", "-1", " 22", "22 ", "2_2", "2e3", "0x16", "２２"} {
		if got, ok := ParsePort(text); ok {
			t.Errorf("ParsePort(%q) = %d; want no port", text, got)
		}
	}
}

func TestDisplayWritesThePortOnlyWhenItIsNot22(t *testing.T) {
	cases := []struct {
		host string
		port int
		want string
	}{
		{"10.0.0.1", 22, "10.0.0.1"},
		{"10.0.0.1", 0, "10.0.0.1"},
		{"10.0.0.1", 2222, "10.0.0.1:2222"},
		{"db.example.org", 2200, "db.example.org:2200"},
		{"2001:db8::1", 22, "2001:db8::1"},
		{"2001:db8::1", 2222, "[2001:db8::1]:2222"},
	}
	for _, c := range cases {
		if got := Display(c.host, c.port); got != c.want {
			t.Errorf("Display(%q, %d) = %q, want %q", c.host, c.port, got, c.want)
		}
	}
}

func TestParsePersonalReadsTheOneWrittenForm(t *testing.T) {
	good := map[string]string{
		"192.0.2.10":                  "192.0.2.10:22",
		"192.0.2.10:2222":             "192.0.2.10:2222",
		"192.0.2.10:1":                "192.0.2.10:1",
		"192.0.2.10:65535":            "192.0.2.10:65535",
		"2001:db8::1":                 "[2001:db8::1]:22",
		"[2001:db8::1]:2222":          "[2001:db8::1]:2222",
		"::ffff:192.0.2.10":           "192.0.2.10:22",
		"[::ffff:192.0.2.10]:2222":    "192.0.2.10:2222",
		"2001:db8::1:2222":            "[2001:db8::1:2222]:22",
		"[2001:db8:0:0::1]:2200":      "[2001:db8::1]:2200",
		"::1":                         "[::1]:22",
		"[2001:DB8::AbC]:3000":        "[2001:db8::abc]:3000",
		"0.0.0.0":                     "0.0.0.0:22",
		"[::ffff:127.0.0.1]:6379":     "127.0.0.1:6379",
		"[::ffff:169.254.169.254]:80": "169.254.169.254:80",
	}
	for text, want := range good {
		got, ok := ParsePersonal(text)
		if !ok || got != netip.MustParseAddrPort(want) {
			t.Errorf("ParsePersonal(%q) = %v, %v; want %s", text, got, ok, want)
		}
	}
	bad := []string{
		"", " 192.0.2.10", "192.0.2.10 ", "192.0.2.10: 2222", "192.0.2.10 :2222",
		"192.0.2.10:22", "[2001:db8::1]:22", "[::1]:22", "[::ffff:192.0.2.10]:22",
		"192.0.2.10:022", "192.0.2.10:0", "192.0.2.10:65536", "192.0.2.10:", "192.0.2.10:+2222", "192.0.2.10:-1",
		"192.0.2.10:2200-2299", "192.0.2.10:2299-2200", "192.0.2.10:2222,2223", "192.0.2.10:2222:2223",
		"[192.0.2.10]:2222", "[2001:db8::1]", "[2001:db8::1]:", "[2001:db8::1]2222", "[2001:db8::1]:2222:1",
		"[fe80::1%eth0]:2222", "fe80::1%eth0", "::ffff:192.0.2.10:2222", "2001:db8::1]:2222", "[2001:db8::1:2222",
		"db.example.org", "db.example.org:2222", "192.0.2.0/24", "3221225994", "0300.0.02.012", "192.0.2.10:ssh",
	}
	for _, text := range bad {
		if got, ok := ParsePersonal(text); ok {
			t.Errorf("ParsePersonal(%q) = %v; want it refused", text, got)
		}
	}
}

func TestPersonalTextIsWhatParsePersonalReads(t *testing.T) {
	for _, text := range []string{"192.0.2.10", "192.0.2.10:2222", "2001:db8::1", "[2001:db8::1]:2222"} {
		endpoint, ok := ParsePersonal(text)
		if !ok || PersonalText(endpoint) != text {
			t.Errorf("%q: read %v %v, written %q", text, endpoint, ok, PersonalText(endpoint))
		}
	}
}

func TestOrDefaultAndValid(t *testing.T) {
	if OrDefault(0) != 22 || OrDefault(2222) != 2222 || !Valid(1) || !Valid(65535) || Valid(0) || Valid(65536) || Valid(-1) {
		t.Error("OrDefault or Valid is wrong")
	}
}

func TestParseTypedAlsoReadsPort22WrittenOut(t *testing.T) {
	good := map[string]string{
		"192.0.2.10": "192.0.2.10:22", "addr:192.0.2.10": "192.0.2.10:22", "192.0.2.10:22": "192.0.2.10:22",
		"addr:192.0.2.10:2222": "192.0.2.10:2222", "[2001:db8::1]:22": "[2001:db8::1]:22", "2001:db8::1": "[2001:db8::1]:22",
		"[::ffff:192.0.2.10]:22": "192.0.2.10:22",
	}
	for text, want := range good {
		if got, ok := ParseTyped(text); !ok || got != netip.MustParseAddrPort(want) {
			t.Errorf("ParseTyped(%q) = %v, %v; want %s", text, got, ok, want)
		}
	}
	for _, text := range []string{"[192.0.2.10]:22", "192.0.2.10:022", "[2001:db8::1:22", "web:22", "addr:", ":22", "[fe80::1%eth0]:22"} {
		if got, ok := ParseTyped(text); ok {
			t.Errorf("ParseTyped(%q) = %v; want it refused", text, got)
		}
	}
}

func TestKnownHostsKeyIsOpenSSHsForm(t *testing.T) {
	cases := map[string]string{
		KnownHostsKey("web", 22): "web", KnownHostsKey("web", 0): "web", KnownHostsKey("web", 2222): "[web]:2222",
		KnownHostsKey("192.0.2.10", 2200): "[192.0.2.10]:2200", KnownHostsKey("2001:db8::1", 2200): "[2001%3Adb8%3A%3A1]:2200", KnownHostsKey("[web]:2222", 22): "%5Bweb%5D%3A2222",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestPersonalKnownHostsKeyIsTheID(t *testing.T) {
	cases := map[string][2]string{
		"192.0.2.7:22":       {"addr:192.0.2.7", "lab"},
		"192.0.2.7:2222":     {"addr:192.0.2.7:2222", ""},
		"[2001:db8::7]:2222": {"addr:[2001:db8::7]:2222", ""},
	}
	for endpoint, want := range cases {
		if key, legacy := PersonalKnownHostsKey(netip.MustParseAddrPort(endpoint), "lab"); key != want[0] || legacy != want[1] {
			t.Errorf("%s: %q %q, want %q", endpoint, key, legacy, want)
		}
	}
}
