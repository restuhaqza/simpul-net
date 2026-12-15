// Package web embeds the built React panel.
//
// The committed dist/placeholder keeps the embed pattern valid in a clean
// checkout. Production and CI builds run npm before go build, which replaces
// the placeholder with index.html and hashed assets.
package web

import "embed"

// Dist contains the Vite build output.
//
//go:embed dist
var Dist embed.FS
