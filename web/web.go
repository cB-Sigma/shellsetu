// Package web embeds the built React app (web/dist, from `npm run build`) into the Go binary.
//
// dist/ is committed holding only .gitkeep so this compiles before the first web build; the server then answers /
// with 503 and a hint until the app is built. The Docker build always builds the app first.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the built app's files, rooted at dist/.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // "dist" is a valid, embedded path; this can't fail
	}
	return sub
}
