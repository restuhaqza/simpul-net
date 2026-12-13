package api

import (
	"sync"
	"time"
)

// rateLimiter is a token bucket per token name. It is deliberately in-memory:
// limits reset when serve restarts.
type rateLimiter struct {
	mu      sync.Mutex
	rps     float64
	burst   float64
	buckets map[string]*tokenBucket
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(requestsPerSecond float64, burst int) *rateLimiter {
	return &rateLimiter{
		rps:     requestsPerSecond,
		burst:   float64(burst),
		buckets: make(map[string]*tokenBucket),
	}
}

// allow consumes one token, or reports how long the caller must wait.
func (l *rateLimiter) allow(name string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	bucket := l.buckets[name]
	if bucket == nil {
		bucket = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[name] = bucket
	} else if elapsed := now.Sub(bucket.last).Seconds(); elapsed > 0 {
		bucket.tokens += elapsed * l.rps
		if bucket.tokens > l.burst {
			bucket.tokens = l.burst
		}
		bucket.last = now
	}
	if bucket.tokens >= 1 {
		bucket.tokens--
		return true, 0
	}
	wait := time.Duration((1 - bucket.tokens) / l.rps * float64(time.Second))
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}
