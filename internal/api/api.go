// Package api exposes Simpul over HTTP.
//
// TODO(P1): add handlers for validate, plan, and apply, then wire them into a
// "simpul serve" subcommand. Nothing calls this package yet.
package api

// Server is the HTTP surface for Simpul.
type Server struct {
	// Addr is the listen address, for example ":8080".
	Addr string
}
