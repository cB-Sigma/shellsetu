package httpapi

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// asset is one file of the built web app, read once at startup.
type asset struct {
	body []byte
	// candidate: the file type and size are worth gzipping, so answers vary on Accept-Encoding from the first request,
	// before the gzipped copy is ready.
	candidate bool
	// gzipped is the body compressed, once that is done in the background and only if it pays; nil until then.
	gzipped     atomic.Pointer[[]byte]
	contentType string
	// etag identifies the content (a hash of it), so a browser that has the file revalidates with one small request.
	etag string
}

// compressible lists the file types worth compressing. Fonts (woff, woff2) and images already are.
var compressible = map[string]bool{".html": true, ".js": true, ".mjs": true, ".css": true, ".wasm": true, ".svg": true, ".json": true, ".map": true, ".txt": true}

// minCompressBytes: below this a gzip header costs about what it saves.
const minCompressBytes = 1024

// contentTypes covers what a web build holds, independent of the machine's mime database (a distroless image has
// none). WebAssembly must be application/wasm or browsers refuse to compile it while it streams.
var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json",
	".map":   "application/json",
	".wasm":  "application/wasm",
	".svg":   "image/svg+xml",
	".txt":   "text/plain; charset=utf-8",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".webp":  "image/webp",
	".ico":   "image/x-icon",
}

// loadAssets reads every servable file of dist into memory and returns them with the ones worth compressing,
// smallest first. Dotfiles (dist/.gitkeep) are left out.
func loadAssets(dist fs.FS) (map[string]*asset, []*asset) {
	assets := map[string]*asset{}
	var candidates []*asset
	_ = fs.WalkDir(dist, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || hidden(name) {
			return nil
		}
		if file := readAsset(dist, name); file != nil {
			assets[name] = file
			if file.candidate {
				candidates = append(candidates, file)
			}
		}
		return nil
	})
	slices.SortFunc(candidates, func(a, b *asset) int { return len(a.body) - len(b.body) })
	return assets, candidates
}

// readAsset reads one file of dist, or returns nil when it cannot be read.
func readAsset(dist fs.FS, name string) *asset {
	body, err := fs.ReadFile(dist, name)
	if err != nil {
		return nil
	}
	extension := strings.ToLower(path.Ext(name))
	contentType := contentTypes[extension]
	if contentType == "" {
		contentType = mime.TypeByExtension(extension)
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	sum := sha256.Sum256(body)
	return &asset{
		body:        body,
		candidate:   compressible[extension] && len(body) >= minCompressBytes,
		contentType: contentType,
		etag:        hex.EncodeToString(sum[:12]),
	}
}

// compressAll gzips files one after the other. It runs in the background so the server listens at once: gzipping
// the 8 MB ssh.wasm at BestCompression takes about a second, and many more under the race detector or on a busy
// machine. Until a file's turn has come it is sent uncompressed; smallest first, so the page and its scripts are
// ready long before the WebAssembly is.
func compressAll(files []*asset) {
	for _, file := range files {
		file.gzipped.Store(gzipOnce(file))
	}
}

// gzipCache holds the compressed bodies by content (asset.etag), so a process that builds several routers over the
// same files (the server's tests) compresses each one once.
var gzipCache sync.Map

// gzipEntry is the compressed form of one content, made once; packed stays nil where gzip does not make it smaller.
type gzipEntry struct {
	once   sync.Once
	packed *[]byte
}

func gzipOnce(file *asset) *[]byte {
	value, _ := gzipCache.LoadOrStore(file.etag, &gzipEntry{})
	entry := value.(*gzipEntry)
	entry.once.Do(func() { entry.packed = compress(file.body) })
	return entry.packed
}

// compress returns body gzipped, or nil when that is not smaller.
func compress(body []byte) *[]byte {
	var packed bytes.Buffer
	writer, _ := gzip.NewWriterLevel(&packed, gzip.BestCompression)
	_, _ = writer.Write(body)
	_ = writer.Close()
	if packed.Len() >= len(body) {
		return nil
	}
	out := packed.Bytes()
	return &out
}

// spa serves the built React app from dist: existing files as they are, and index.html for every other path so
// client-side routes (/about, /orders/42) work as deep links and on reload.
//
// Caching: Vite's hashed files under /assets/ never change, so they are cached for a year. Everything else
// (index.html, ssh.wasm, wasm_exec.js, the service worker) keeps its URL across deploys, so it is revalidated on every
// load against an ETag of its content: unchanged files cost a 304 without a body, and a deploy is picked up at once.
// A missing /assets/ file is a 404, not index.html, so a stale page gets an error instead of HTML parsed as
// JavaScript.
//
// Compression: text and WebAssembly are gzipped once, in the background after startup (compressAll), and sent that
// way to browsers that accept it (Vary: Accept-Encoding); ssh.wasm goes from about 8.4 MB to about 2.3 MB.
func spa(dist fs.FS) http.Handler {
	return newSPA(dist, func(work func()) { go work() })
}

// newSPA is spa with the way the compression is started: in the background, or held back by a test.
func newSPA(dist fs.FS, background func(func())) http.Handler {
	assets, candidates := loadAssets(dist)
	if len(candidates) > 0 {
		background(func() { compressAll(candidates) })
	}
	index := assets["index.html"]
	if index == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(headerCacheControl, noStore)
			http.Error(w, "The web app isn't built: run `npm run build` in web/ and restart the server.", http.StatusServiceUnavailable)
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		hashed := strings.HasPrefix(name, "assets/")
		file := assets[name]
		switch {
		case name == "":
			file = index
		case file == nil && (hashed || hidden(name)):
			http.NotFound(w, r)
			return
		case file == nil:
			file = index
		}
		if hashed {
			w.Header().Set(headerCacheControl, "public, max-age=31536000, immutable")
		} else {
			w.Header().Set(headerCacheControl, "no-cache")
		}
		file.serve(w, r)
	})
}

// serve writes the file, compressed when the browser accepts it, or 304 when the browser already has this content.
func (a *asset) serve(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	body, etag := a.body, `"`+a.etag+`"`
	if a.candidate {
		// The answer depends on the request's Accept-Encoding, whichever form is sent, and from the first request:
		// until the gzipped copy is ready every browser gets the plain one, and a cache must still keep them apart.
		h.Add("Vary", "Accept-Encoding")
		// One load: the body, its ETag and its length below always describe the same representation.
		if packed := a.gzipped.Load(); packed != nil && acceptsGzip(r.Header.Get("Accept-Encoding")) {
			// A different representation needs its own validator.
			body, etag = *packed, `"`+a.etag+`-gzip"`
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("ETag", etag)
	h.Set("Content-Type", a.contentType)
	if matchesETag(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// acceptsGzip reports whether an Accept-Encoding header allows gzip ("gzip", "gzip;q=0.8", "*"; not "gzip;q=0").
func acceptsGzip(header string) bool {
	for part := range strings.SplitSeq(header, ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if coding = strings.ToLower(strings.TrimSpace(coding)); coding != "gzip" && coding != "*" {
			continue
		}
		if q, ok := strings.CutPrefix(strings.ReplaceAll(strings.ToLower(params), " ", ""), "q="); ok {
			if value, err := strconv.ParseFloat(q, 64); err == nil && value == 0 {
				continue
			}
		}
		return true
	}
	return false
}

// matchesETag reports whether an If-None-Match header names etag (weak comparison, as the header requires).
func matchesETag(header, etag string) bool {
	if strings.TrimSpace(header) == "*" {
		return true
	}
	for candidate := range strings.SplitSeq(header, ",") {
		if strings.TrimPrefix(strings.TrimSpace(candidate), "W/") == etag {
			return true
		}
	}
	return false
}

// hidden reports whether any element of the slash-separated name starts with a dot.
func hidden(name string) bool {
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}
