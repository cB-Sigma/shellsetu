package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/gif"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// tinyGIF returns a valid 1x1 GIF.
func tinyGIF(t *testing.T) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, 1, 1), color.Palette{color.Black, color.White})
	var buf bytes.Buffer
	if err := gif.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// paddedGIF returns a valid GIF of exactly size bytes: tinyGIF with a comment extension before its trailer.
func paddedGIF(t *testing.T, size int) []byte {
	t.Helper()
	base := tinyGIF(t)
	body := base[:len(base)-1]       // without the trailer
	rest := size - len(body) - 1 - 3 // what the comment's sub-blocks take: the extension header (2) and terminator (1)
	if rest < 2 {
		t.Fatalf("size %d too small to pad", size)
	}
	out := append([]byte{}, body...)
	out = append(out, 0x21, 0xFE)
	for rest > 0 {
		n := min(rest-1, 255)
		if rest-(n+1) == 1 { // a lone byte left over cannot be a sub-block: take one less now
			n--
		}
		out = append(out, byte(n))
		out = append(out, bytes.Repeat([]byte{'x'}, n)...)
		rest -= n + 1
	}
	out = append(out, 0x00, 0x3B)
	if len(out) != size {
		t.Fatalf("paddedGIF made %d bytes, want %d", len(out), size)
	}
	return out
}

func TestPaddedGIFDecodes(t *testing.T) {
	for _, size := range []int{100, 300, 301, 302, mediaMaxBytes} {
		data := paddedGIF(t, size)
		if !isWholeGIF(data) {
			t.Errorf("paddedGIF(%d) is not accepted as a whole GIF", size)
		}
	}
}

func TestCheckFile(t *testing.T) {
	gifData := tinyGIF(t)
	webp := []byte("RIFF\x1a\x00\x00\x00WEBPVP8L\x0d\x00\x00\x00\x2f\x00\x00\x00\x10\x07\x10\x11\x11\x88\x88\xfe\x07\x00")
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")
	zip := []byte("PK\x03\x04\x14\x00\x00\x00\x00\x00payload.shPK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	// A WebP with a ZIP appended (its RIFF size no longer matches the file), and one whose RIFF size is too small.
	webpWrongSize := cat(webp, zip)
	webpShortSize := append([]byte{}, webp...)
	binary.LittleEndian.PutUint32(webpShortSize[4:8], uint32(len(webp)-8-2))

	tests := []checkFileCase{
		{name: "README.md", content: []byte("# text\n"), allowed: true},
		{name: "docs/media/demo.gif", content: gifData, allowed: true},
		{name: "docs/media/tour.webp", content: webp, allowed: true},
		{name: "docs/media/TOUR.WEBP", content: webp, allowed: true},
		{name: "docs/media/at-cap.gif", content: paddedGIF(t, mediaMaxBytes), allowed: true},

		{name: "docs/media/too-big.gif", content: paddedGIF(t, mediaMaxBytes+1)},
		{name: "docs/media/shot.png", content: png},
		{name: "docs/media/demo.mp4", content: []byte("\x00\x00\x00\x18ftypmp42")},
		{name: "docs/media/demo.webm", content: []byte("\x1aE\xdf\xa3")},
		{name: "docs/media/fake.gif", content: png},
		{name: "docs/media/fake.webp", content: gifData},
		{name: "docs/media/header-only.gif", content: []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")},
		{name: "docs/media/gif-zip.gif", content: cat(gifData, zip)},
		{name: "docs/media/gif-zip-trailer.gif", content: cat(gifData, zip, []byte{0x3B})},
		{name: "docs/media/gif-zip-header.gif", content: cat([]byte("GIF89a"), zip)},
		{name: "docs/media/webp-zip.webp", content: webpWrongSize},
		{name: "docs/media/webp-short-size.webp", content: webpShortSize},
		{name: "docs/media/riff-only.webp", content: []byte("RIFF\x03\x00\x00\x00WEB")},
		{name: "docs/media/sub/demo.gif", content: gifData},
		{name: "docs/media2/demo.gif", content: gifData},
		{name: "docs/demo.gif", content: gifData},
		{name: "web/public/logo.webp", content: webp},
		{name: "demo.gif", content: gifData},
		{name: "docs/media/notes.bin", content: []byte("text")},
		{name: "docs/media/blob.txt", content: []byte("a\x00b")},
		{name: "docs/media/link.webp", link: "tour.webp"},
		{name: "docs/media/link.gif", link: "../../outside.gif"},
		{name: "docs/media/link.txt", link: "../../README.md"},
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "outside.gif"), gifData, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		writeCheckFileCase(t, root, tc)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { assertCheckFile(t, root, tc) })
	}
}

// checkFileCase is one file for TestCheckFile: its content, or a symbolic link, and whether checkFile allows it.
type checkFileCase struct {
	name    string
	content []byte
	link    string // when set, name is a symbolic link to this target instead of a file
	allowed bool
}

// writeCheckFileCase creates tc's file or link under root. Links are left out on Windows, where they need privileges.
func writeCheckFileCase(t *testing.T, root string, tc checkFileCase) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(tc.name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	switch {
	case tc.link == "":
		err = os.WriteFile(path, tc.content, 0o644)
	case runtime.GOOS != "windows":
		err = os.Symlink(tc.link, path)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func assertCheckFile(t *testing.T, root string, tc checkFileCase) {
	if tc.link != "" && runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	problem := checkFile(root, tc.name)
	if tc.allowed && problem != "" {
		t.Errorf("checkFile(%q) = %q, want it allowed", tc.name, problem)
	}
	if !tc.allowed && problem == "" {
		t.Errorf("checkFile(%q) allowed it, want it refused", tc.name)
	}
}

// TestMediaDir checks the files of a docs/media folder given in CHECKFILES_MEDIA_DIR (the public export's images,
// which are not in this repository) with the same rules as the repository's own docs/media.
func TestMediaDir(t *testing.T) {
	dir := os.Getenv("CHECKFILES_MEDIA_DIR")
	if dir == "" {
		t.Skip("CHECKFILES_MEDIA_DIR not set")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		ext := filepath.Ext(e.Name())
		if ext != ".webp" && ext != ".gif" {
			continue
		}
		if problem := checkMedia(filepath.Join(dir, e.Name()), ext); problem != "" {
			t.Errorf("%s: %s", e.Name(), problem)
		} else {
			t.Logf("%s: allowed", e.Name())
		}
	}
}

func TestIsMediaPath(t *testing.T) {
	for name, want := range map[string]bool{
		"docs/media/a.gif":        true,
		"docs/media/":             false,
		"docs/media/x/a.gif":      false,
		"docs/media/../a.gif":     false,
		"docs/media/./a.gif":      false,
		"docs/mediax/a.gif":       false,
		"x/docs/media/a.gif":      false,
		"Docs/Media/a.gif":        false,
		"docs/media/.hidden.webp": true,
	} {
		if got := isMediaPath(name); got != want {
			t.Errorf("isMediaPath(%q) = %v, want %v", name, got, want)
		}
	}
}
