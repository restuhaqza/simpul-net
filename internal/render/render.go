// Package render turns resolved intent into device configuration text.
//
// TODO(P1): add the FortiOS renderer and a golden-file test for it. Nothing
// calls this package yet.
package render

import (
	"context"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

// Renderer produces device configuration from an intent.
type Renderer interface {
	Render(ctx context.Context, in *intent.Intent) ([]byte, error)
}
