package sshclient

import (
	"os"
	"testing"
)

func TestModeText(t *testing.T) {
	cases := map[string]os.FileMode{
		"-rw-r--r--": 0o644,
		"drwxr-xr-x": os.ModeDir | 0o755,
		"lrwxrwxrwx": os.ModeSymlink | 0o777,
		"-rwsr-xr-x": os.ModeSetuid | 0o755,
		"-rwSr--r--": os.ModeSetuid | 0o644,
		"drwxrwsr-x": os.ModeDir | os.ModeSetgid | 0o775,
		"drwxrwxrwt": os.ModeDir | os.ModeSticky | 0o777,
		"drwxr-x--T": os.ModeDir | os.ModeSticky | 0o750,
		"prw-------": os.ModeNamedPipe | 0o600,
		"srwxr-xr-x": os.ModeSocket | 0o755,
		"crw-rw-rw-": os.ModeDevice | os.ModeCharDevice | 0o666,
		"brw-rw----": os.ModeDevice | 0o660,
		"----------": 0,
	}
	for want, mode := range cases {
		if got := ModeText(mode); got != want {
			t.Errorf("ModeText(%v) = %q, want %q", mode, got, want)
		}
	}
}

func TestUnixPermissionsRoundTrip(t *testing.T) {
	for _, bits := range []uint32{0, 0o644, 0o755, 0o4755, 0o2775, 0o1777, 0o7777} {
		if got := unixPermissions(goMode(bits)); got != bits {
			t.Errorf("unixPermissions(goMode(%o)) = %o", bits, got)
		}
	}
	if got := unixPermissions(os.ModeDir | os.ModeSymlink | 0o700); got != 0o700 {
		t.Errorf("type bits leaked into the permissions: %o", got)
	}
}

func TestKindOf(t *testing.T) {
	cases := map[os.FileMode]string{
		0o644:                         "file",
		os.ModeDir | 0o755:            "directory",
		os.ModeSymlink | 0o777:        "symlink",
		os.ModeSocket | 0o755:         "other",
		os.ModeDevice | 0o660:         "other",
		os.ModeSymlink | os.ModeDir:   "symlink",
		os.ModeNamedPipe | os.ModeDir: "directory",
	}
	for mode, want := range cases {
		if got := kindOf(mode); got != want {
			t.Errorf("kindOf(%v) = %q, want %q", mode, got, want)
		}
	}
}
