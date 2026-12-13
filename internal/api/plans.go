package api

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

const (
	planTTL      = 15 * time.Minute
	maxPlanCache = 1024
)

// planCache remembers the plan ids this server issued, so apply can tell an
// unknown id (404) from an id that was planned but no longer matches the device
// (409). It holds ids only, never configs or secrets.
type planCache struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]time.Time
}

// planToken binds the desired plan to the state the device reported when the
// plan was issued. An empty or stale plan id is therefore distinguishable even
// when the intent has not changed.
func planToken(diff driver.Diff) string {
	sum := sha256.Sum256([]byte(diff.PlanID + "\x00" + diff.ObservedID))
	return hex.EncodeToString(sum[:8])
}

func newPlanCache(now func() time.Time) *planCache {
	return &planCache{now: now, entries: make(map[string]time.Time)}
}

func (c *planCache) remember(id string) {
	if id == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked()
	if len(c.entries) >= maxPlanCache {
		oldestID := ""
		var oldest time.Time
		for candidate, at := range c.entries {
			if oldestID == "" || at.Before(oldest) {
				oldestID, oldest = candidate, at
			}
		}
		delete(c.entries, oldestID)
	}
	c.entries[id] = c.now()
}

func (c *planCache) known(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked()
	_, ok := c.entries[id]
	return ok
}

func (c *planCache) pruneLocked() {
	cutoff := c.now().Add(-planTTL)
	for id, at := range c.entries {
		if at.Before(cutoff) {
			delete(c.entries, id)
		}
	}
}
