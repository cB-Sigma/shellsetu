package httpapi

import (
	"bytes"
	"compress/gzip"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// Targets, headers and values the tests below use again and again.
const (
	wasmTarget            = "/ssh.wasm"
	indexFile             = "index.html"
	appTitle              = "<title>app</title>"
	headerAcceptEncoding  = "Accept-Encoding"
	headerContentEncoding = "Content-Encoding"
	headerContentLength   = "Content-Length"
	headerContentType     = "Content-Type"
	headerIfNoneMatch     = "If-None-Match"
	cacheRevalidate       = "no-cache"
	cacheImmutable        = "public, max-age=31536000, immutable"
)

var builtApp = fstest.MapFS{
	indexFile:             {Data: []byte("<!doctype html><title>app</title>")},
	"assets/index-abc.js": {Data: []byte("console.log(1)")},
	"robots.txt":          {Data: []byte("User-agent: *")},
	".gitkeep":            {Data: nil},
}

func TestSPA(t *testing.T) {
	h := newTestRouter(Deps{Web: builtApp, RuntimeEnv: []byte("globalThis.import_meta_env = {};\n")})
	tests := []struct {
		target, wantBody, wantCache string
		status                      int
	}{
		{"/", appTitle, cacheRevalidate, http.StatusOK},
		{"/index.html", appTitle, cacheRevalidate, http.StatusOK},
		{"/about", appTitle, cacheRevalidate, http.StatusOK},
		{"/orders/42/edit", appTitle, cacheRevalidate, http.StatusOK},
		{"/assets/index-abc.js", "console.log(1)", cacheImmutable, http.StatusOK},
		{"/robots.txt", "User-agent", cacheRevalidate, http.StatusOK},
		{"/assets/missing.js", "404", "", http.StatusNotFound},
		{"/.gitkeep", "404", "", http.StatusNotFound},
		{"/api/v1/unknown", `"success":false`, "", http.StatusNotFound},
		{"/__import_meta_env__.js", "globalThis.import_meta_env", "no-store", http.StatusOK},
	}
	for _, tt := range tests {
		rec := get(t, h, tt.target)
		if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.wantBody) {
			t.Errorf("GET %s = %d %q, want %d containing %q", tt.target, rec.Code, rec.Body, tt.status, tt.wantBody)
		}
		if tt.wantCache != "" && rec.Header().Get(headerCacheControl) != tt.wantCache {
			t.Errorf("GET %s Cache-Control = %q, want %q", tt.target, rec.Header().Get(headerCacheControl), tt.wantCache)
		}
	}
}

func TestSPARejectsWrites(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestRouter(Deps{Web: builtApp}).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/about", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /about = %d, want 405", rec.Code)
	}
}

func TestSPAWithoutBuild(t *testing.T) {
	rec := get(t, newTestRouter(Deps{}), "/")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "npm run build") {
		t.Errorf("GET / without a build = %d %q, want 503 with a hint", rec.Code, rec.Body)
	}
	if rec := get(t, newTestRouter(Deps{}), "/health"); rec.Code != http.StatusOK {
		t.Errorf("GET /health without a build = %d, want 200", rec.Code)
	}
}

// wasmBody is large and repetitive enough to be compressed.
var wasmBody = append([]byte("\x00asm\x01\x00\x00\x00"), bytes.Repeat([]byte("webssh "), 2000)...)

var compressedApp = fstest.MapFS{
	indexFile:               {Data: []byte("<!doctype html><title>app</title>" + strings.Repeat("<!-- padding -->", 100))},
	"ssh.wasm":              {Data: wasmBody},
	"wasm_exec.js":          {Data: []byte(strings.Repeat("globalThis.Go = class {};\n", 100))},
	"assets/index-abc.js":   {Data: []byte(strings.Repeat("console.log(1);", 200))},
	"assets/font-abc.woff2": {Data: bytes.Repeat([]byte("already compressed"), 200)},
	"assets/tiny-abc.css":   {Data: []byte("a{}")},
}

func request(h http.Handler, target string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// waitForGzip waits until the background compression has reached target (files are compressed smallest first).
func waitForGzip(t *testing.T, h http.Handler, target string) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if request(h, target, map[string]string{headerAcceptEncoding: "gzip"}).Header().Get(headerContentEncoding) == "gzip" {
			return
		}
	}
	t.Fatalf("%s was not compressed within a minute", target)
}

func TestSPACompression(t *testing.T) {
	h := newTestRouter(Deps{Web: compressedApp})
	waitForGzip(t, h, wasmTarget)

	rec := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip, deflate, br"})
	if rec.Code != http.StatusOK || rec.Header().Get(headerContentEncoding) != "gzip" {
		t.Fatalf("GET /ssh.wasm with gzip accepted = %d, Content-Encoding %q", rec.Code, rec.Header().Get(headerContentEncoding))
	}
	if got := rec.Header().Get(headerContentType); got != "application/wasm" {
		t.Errorf("Content-Type = %q, want application/wasm", got)
	}
	if got := rec.Header().Get("Vary"); got != headerAcceptEncoding {
		t.Errorf("Vary = %q, want Accept-Encoding", got)
	}
	if got := rec.Header().Get(headerCacheControl); got != cacheRevalidate {
		t.Errorf("ssh.wasm Cache-Control = %q: its URL is not versioned, so it must be revalidated", got)
	}
	if rec.Body.Len() >= len(wasmBody) {
		t.Errorf("compressed body is %d bytes, the file is %d", rec.Body.Len(), len(wasmBody))
	}
	reader, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	if unpacked, _ := io.ReadAll(reader); !bytes.Equal(unpacked, wasmBody) {
		t.Error("the gzipped body does not unpack to the file")
	}
	checkRevalidation(t, h, rec.Header().Get("ETag"))
	checkEncodingPerFile(t, h)

	head := httptest.NewRecorder()
	h.ServeHTTP(head, httptest.NewRequest(http.MethodHead, wasmTarget, nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get(headerContentLength) == "" {
		t.Errorf("HEAD /ssh.wasm = %d with %d bytes, Content-Length %q", head.Code, head.Body.Len(), head.Header().Get(headerContentLength))
	}
}

// checkRevalidation: the uncompressed answer is a different entity from the gzipped one (gzipTag), and a browser
// that has the file is told so without a body.
func checkRevalidation(t *testing.T, h http.Handler, gzipTag string) {
	t.Helper()
	plain := request(h, wasmTarget, nil)
	if plain.Header().Get(headerContentEncoding) != "" || !bytes.Equal(plain.Body.Bytes(), wasmBody) {
		t.Errorf("GET /ssh.wasm without Accept-Encoding: Content-Encoding %q, %d bytes", plain.Header().Get(headerContentEncoding), plain.Body.Len())
	}
	if plain.Header().Get("Vary") != headerAcceptEncoding {
		t.Error("the uncompressed answer must vary on Accept-Encoding too")
	}
	plainTag := plain.Header().Get("ETag")
	if gzipTag == "" || plainTag == "" || gzipTag == plainTag {
		t.Errorf("ETags: gzip %q, plain %q; want two different ones", gzipTag, plainTag)
	}
	if refused := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip;q=0, identity"}); refused.Header().Get(headerContentEncoding) != "" {
		t.Error("gzip;q=0 was answered with gzip")
	}

	// A browser that has the file asks again with its ETag and gets no body.
	again := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip", headerIfNoneMatch: gzipTag})
	if again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Errorf("revalidation = %d with %d bytes, want 304 without a body", again.Code, again.Body.Len())
	}
	if stale := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip", headerIfNoneMatch: `"something-else"`}); stale.Code != http.StatusOK {
		t.Errorf("revalidation with another ETag = %d, want 200", stale.Code)
	}
}

// checkEncodingPerFile: which files are gzipped, how long each may be cached, and that each has an ETag.
func checkEncodingPerFile(t *testing.T, h http.Handler) {
	t.Helper()
	tests := []struct {
		target, wantEncoding, wantCache, wantType string
	}{
		{"/", "gzip", cacheRevalidate, "text/html; charset=utf-8"},
		{"/some/client/route", "gzip", cacheRevalidate, "text/html; charset=utf-8"},
		{"/wasm_exec.js", "gzip", cacheRevalidate, "text/javascript; charset=utf-8"},
		{"/assets/index-abc.js", "gzip", cacheImmutable, "text/javascript; charset=utf-8"},
		// Fonts are compressed already, and a tiny file is not worth a gzip header.
		{"/assets/font-abc.woff2", "", cacheImmutable, "font/woff2"},
		{"/assets/tiny-abc.css", "", cacheImmutable, "text/css; charset=utf-8"},
	}
	for _, tt := range tests {
		rec := request(h, tt.target, map[string]string{headerAcceptEncoding: "gzip"})
		if rec.Code != http.StatusOK || rec.Header().Get(headerContentEncoding) != tt.wantEncoding || rec.Header().Get(headerCacheControl) != tt.wantCache || rec.Header().Get(headerContentType) != tt.wantType {
			t.Errorf("GET %s = %d, Content-Encoding %q, Cache-Control %q, Content-Type %q; want %q, %q, %q", tt.target, rec.Code,
				rec.Header().Get(headerContentEncoding), rec.Header().Get(headerCacheControl), rec.Header().Get(headerContentType), tt.wantEncoding, tt.wantCache, tt.wantType)
		}
		if rec.Header().Get("ETag") == "" {
			t.Errorf("GET %s has no ETag", tt.target)
		}
	}
}

// TestNewRouterDoesNotWaitForCompression: the server listens before its files are gzipped (an 8 MB ssh.wasm took
// 15 s and more at startup under the race detector), and the first answers are the files uncompressed. The content
// is new on every run, so no compressed copy is cached from an earlier one.
func TestNewRouterDoesNotWaitForCompression(t *testing.T) {
	words := []string{"ssh", "relay", "socket", "terminal", "session", "certificate", "keychain", "browser"}
	var big bytes.Buffer
	for big.Len() < 512<<10 {
		big.WriteString(words[rand.IntN(len(words))])
		big.WriteString(strconv.Itoa(rand.IntN(1000)))
	}
	began := time.Now()
	h := newTestRouter(Deps{Web: fstest.MapFS{indexFile: {Data: []byte("<!doctype html>")}, "ssh.wasm": {Data: big.Bytes()}}})
	routerTook := time.Since(began)

	first := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip"})
	checkPlain(t, first, big.Bytes())
	waitForGzip(t, h, wasmTarget)
	t.Logf("NewRouter took %v, the gzipped copy was ready after %v", routerTook, time.Since(began))
}

// TestSPABeforeCompression: while the gzipped copy is not ready, a browser that accepts gzip gets the plain file with
// its own ETag, length and Vary, and once it is ready the gzipped one; requests during the compression are race-free.
func TestSPABeforeCompression(t *testing.T) {
	var held func()
	h := newSPA(compressedApp, func(work func()) { held = work })
	if held == nil {
		t.Fatal("the compression was not started")
	}
	gzipAccepted := map[string]string{headerAcceptEncoding: "gzip"}

	plain := request(h, wasmTarget, gzipAccepted)
	checkPlain(t, plain, wasmBody)
	if again := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip", headerIfNoneMatch: plain.Header().Get("ETag")}); again.Code != http.StatusNotModified {
		t.Errorf("revalidation of the plain answer = %d, want 304", again.Code)
	}
	head := httptest.NewRecorder()
	h.ServeHTTP(head, httptest.NewRequest(http.MethodHead, wasmTarget, nil))
	if head.Header().Get(headerContentLength) != strconv.Itoa(len(wasmBody)) || head.Body.Len() != 0 {
		t.Errorf("HEAD /ssh.wasm: Content-Length %q, %d bytes", head.Header().Get(headerContentLength), head.Body.Len())
	}

	compressWhileServing(t, h, held)

	packed := request(h, wasmTarget, gzipAccepted)
	if packed.Header().Get(headerContentEncoding) != "gzip" || packed.Header().Get("ETag") == plain.Header().Get("ETag") {
		t.Errorf("after compression: Content-Encoding %q, ETag %q (plain %q)", packed.Header().Get(headerContentEncoding), packed.Header().Get("ETag"), plain.Header().Get("ETag"))
	}
	if stale := request(h, wasmTarget, map[string]string{headerAcceptEncoding: "gzip", headerIfNoneMatch: plain.Header().Get("ETag")}); stale.Code != http.StatusOK {
		t.Errorf("revalidation of the plain ETag once gzip is ready = %d, want 200 with the gzipped file", stale.Code)
	}
}

// compressWhileServing runs the held compression while requests for the file go on (race-free under -race), each
// answer whole whichever representation it is.
func compressWhileServing(t *testing.T, h http.Handler, compression func()) {
	t.Helper()
	gzipAccepted := map[string]string{headerAcceptEncoding: "gzip"}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				if rec := request(h, wasmTarget, gzipAccepted); rec.Code != http.StatusOK || rec.Header().Get(headerContentLength) != strconv.Itoa(rec.Body.Len()) {
					t.Errorf("GET /ssh.wasm during compression = %d, Content-Length %q for %d bytes", rec.Code, rec.Header().Get(headerContentLength), rec.Body.Len())
				}
			}
		})
	}
	wg.Go(compression)
	wg.Wait()
}

// checkPlain: rec is the file body sent uncompressed, with headers that describe exactly that.
func checkPlain(t *testing.T, rec *httptest.ResponseRecorder, body []byte) {
	t.Helper()
	header := rec.Header()
	if rec.Code != http.StatusOK || header.Get(headerContentEncoding) != "" || !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("GET = %d, Content-Encoding %q, %d bytes; want 200, the file uncompressed (%d bytes)", rec.Code, header.Get(headerContentEncoding), rec.Body.Len(), len(body))
	}
	if header.Get(headerContentLength) != strconv.Itoa(len(body)) || header.Get("Vary") != headerAcceptEncoding || strings.HasSuffix(header.Get("ETag"), `-gzip"`) {
		t.Errorf("plain answer: Content-Length %q, Vary %q, ETag %q", header.Get(headerContentLength), header.Get("Vary"), header.Get("ETag"))
	}
}
