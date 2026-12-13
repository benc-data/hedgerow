// Package access implements per-caller decrypt rate limits.
package access

import (
	"sync"
	"time"
)

// Limiter is a token bucket per caller, shared by all of that caller's
// connections. Capacity equals the per-minute rate.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLimiter returns an empty limiter.
func NewLimiter() *Limiter {
	return &Limiter{buckets: map[string]*bucket{}, now: time.Now}
}

func (l *Limiter) refill(caller string, perMinute int) *bucket {
	now := l.now()
	b, ok := l.buckets[caller]
	if !ok {
		b = &bucket{tokens: float64(perMinute), last: now}
		l.buckets[caller] = b
		return b
	}
	elapsed := now.Sub(b.last).Minutes()
	b.tokens += elapsed * float64(perMinute)
	if b.tokens > float64(perMinute) {
		b.tokens = float64(perMinute)
	}
	b.last = now
	return b
}

// Take consumes n tokens. It returns false, consuming nothing, when fewer
// than n remain. perMinute <= 0 means unlimited.
func (l *Limiter) Take(caller string, perMinute, n int) bool {
	if perMinute <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.refill(caller, perMinute)
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// Exhausted reports whether the caller has less than one token left.
func (l *Limiter) Exhausted(caller string, perMinute int) bool {
	if perMinute <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refill(caller, perMinute).tokens < 1
}
