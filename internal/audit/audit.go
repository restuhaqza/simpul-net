// Package audit records who changed what, so a policy change can be traced
// back to a person and a moment.
//
// TODO(P0.5): back Recorder with the audit_log table in package store. Nothing
// calls this package yet.
package audit

import (
	"context"
	"time"
)

// Event is one recorded action.
type Event struct {
	At     time.Time
	Actor  string
	Action string
	Object string
	Detail string
}

// Recorder stores audit events.
type Recorder interface {
	Record(ctx context.Context, event Event) error
}
