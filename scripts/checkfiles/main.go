// Command checkfiles fails when the repository contains a binary file or an image, font or media file.
//
// Template repositories hold text only: real assets are downloaded at build time (see docs/GUIDE.md). It checks the
// files git tracks (`git ls-files`), or, outside a git checkout, every file except dependency and build directories.
//
// The one exception is the README's demo media: a regular WebP or GIF file directly under docs/media/, of at most
// mediaMaxBytes, whose whole content is that format (a WebP's RIFF size matches the file; a GIF decodes completely and
// ends with its trailer). Video, PNG, links and everything else stay refused there too.
//
//	go run ./scripts/checkfiles
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/gif"
	"io"
	"io/fs"
	"os"
	"os/exec"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strings"
)

// Image, font, media, document and archive extensions. SVG counts as an image: inline a tiny one in code instead.
var forbidden = []string{
	".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".ico", ".icns", ".tif", ".tiff", ".heic", ".psd", ".svg",
	".ttf", ".otf", ".woff", ".woff2", ".eot",
	".mp4", ".webm", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".ogg", ".flac", ".m4a",
	".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
	".zip", ".gz", ".tgz", ".tar", ".7z", ".rar", ".jar", ".war",
	".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".class", ".o", ".a",
}

// The README's demo media: the only place an image may live, the formats it may have, and the size cap per file.
const (
	mediaDir      = "docs/media/"
	mediaMaxBytes = 5 << 19 // 2.5 MiB
)

var mediaExts = []string{".webp", ".gif"}

// Directories skipped when walking outside git: dependencies and build output, which are git-ignored anyway.
var skipDirs = []string{".git", "node_modules", "dist", "bin", "out", "coverage"}

func main() {
	files, err := trackedFiles()
	if err != nil {
		fmt.Fprintln(os.Stderr, "checkfiles:", err)
		os.Exit(2)
	}
	var problems []string
	for _, file := range files {
		if problem := checkFile(".", file); problem != "" {
			problems = append(problems, file+": "+problem)
		}
	}
	if len(problems) > 0 {
		fmt.Fprintln(os.Stderr, "Binary, image, font and media files aren't allowed in this repository; download them at build time instead (see docs/GUIDE.md):")
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "  "+p)
		}
		os.Exit(1)
	}
	fmt.Printf("checkfiles: %d files, all text or allowed docs/media images\n", len(files))
}

// checkFile returns why the file name (relative to root, as git lists it) is not allowed, or "" when it is.
func checkFile(root, name string) string {
	path := filepath.Join(root, filepath.FromSlash(name))
	ext := strings.ToLower(filepath.Ext(name))
	if isMediaPath(name) {
		info, err := os.Lstat(path)
		if err != nil {
			return err.Error()
		}
		if !info.Mode().IsRegular() {
			return "not a regular file (docs/media holds image files only, no links or other kinds)"
		}
		if slices.Contains(mediaExts, ext) {
			return checkMedia(path, ext)
		}
	}
	if slices.Contains(forbidden, ext) {
		return "image, font, media or archive file"
	}
	binary, err := isBinary(path)
	if err != nil {
		return err.Error()
	}
	if binary {
		return "binary content"
	}
	return ""
}

// isMediaPath reports whether name is a file directly in docs/media/, not in a subdirectory or outside it.
func isMediaPath(name string) bool {
	name = filepath.ToSlash(name)
	rest, ok := strings.CutPrefix(name, mediaDir)
	return ok && rest != "" && !strings.Contains(rest, "/") && pathpkg.Clean(name) == name
}

// checkMedia checks a docs/media image: a regular file within the size cap, whose whole content is the format its
// extension names, with nothing appended (a polyglot such as a GIF followed by a ZIP is refused).
func checkMedia(path, ext string) string {
	info, err := os.Lstat(path)
	if err != nil {
		return err.Error()
	}
	if !info.Mode().IsRegular() {
		return "not a regular file (docs/media holds image files only, no links or other kinds)"
	}
	if info.Size() > mediaMaxBytes {
		return fmt.Sprintf("%d bytes, over the %d-byte cap for docs/media images", info.Size(), mediaMaxBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err.Error()
	}
	var ok bool
	switch ext {
	case ".gif":
		ok = isWholeGIF(data)
	case ".webp":
		ok = isWholeWebP(data)
	}
	if !ok {
		return "content is not a " + strings.TrimPrefix(ext, ".") + " image, or has data after it"
	}
	return ""
}

// isWholeGIF reports whether data is a GIF that decodes completely and ends with the trailer byte 0x3B.
func isWholeGIF(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("GIF87a")) && !bytes.HasPrefix(data, []byte("GIF89a")) {
		return false
	}
	if len(data) == 0 || data[len(data)-1] != 0x3B {
		return false
	}
	r := bytes.NewReader(data)
	// bytes.Reader is an io.ByteReader, so the decoder reads from it directly and stops right after the trailer:
	// anything left unread is data after the image.
	_, err := gif.DecodeAll(r)
	return err == nil && r.Len() == 0
}

// isWholeWebP reports whether data is a RIFF WEBP file whose RIFF size field, plus the 8 bytes of the RIFF header,
// is exactly the file's size.
func isWholeWebP(data []byte) bool {
	if len(data) < 12 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return false
	}
	return uint64(binary.LittleEndian.Uint32(data[4:8]))+8 == uint64(len(data))
}

func trackedFiles() ([]string, error) {
	if out, err := exec.Command("git", "ls-files", "-z").Output(); err == nil {
		var files []string
		for _, f := range strings.Split(string(out), "\x00") {
			// A tracked file deleted in the working tree is the change being made, not a file to check.
			if _, statErr := os.Lstat(f); f != "" && statErr == nil {
				files = append(files, f)
			}
		}
		return files, nil
	}
	return walkedFiles()
}

// walkedFiles lists the regular files under the working directory, for a copy of the repository without git.
func walkedFiles() ([]string, error) {
	var files []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != "." && slices.Contains(skipDirs, d.Name()):
			return filepath.SkipDir
		case d.Type().IsRegular():
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

// isBinary reports whether the file's first 8000 bytes contain a NUL byte, the test git itself uses.
func isBinary(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	head := make([]byte, 8000)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, err
	}
	return bytes.IndexByte(head[:n], 0) >= 0, nil
}
