package access

import (
	"sync"
	"testing"
	"time"
)

func TestTokenBucket(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < 60; i++ {
		if !l.Take("app", 60, 1) {
			t.Fatalf("take %d refused", i)
		}
	}
	if l.Take("app", 60, 1) {
		t.Fatal("61st take allowed")
	}
	if !l.Exhausted("app", 60) {
		t.Fatal("should be exhausted")
	}
	if !l.Take("other", 60, 1) {
		t.Fatal("buckets are not per caller")
	}
	now = now.Add(time.Second)
	if !l.Take("app", 60, 1) || l.Take("app", 60, 1) {
		t.Fatal("refill should add one token per second at 60/min")
	}
	now = now.Add(time.Hour)
	if !l.Take("app", 60, 60) || l.Take("app", 60, 1) {
		t.Fatal("capacity should cap at the per-minute rate")
	}
	if !l.Take("free", 0, 1_000_000) || l.Exhausted("free", 0) {
		t.Fatal("zero rate means unlimited")
	}
}

func TestConcurrentTake(t *testing.T) {
	l := NewLimiter()
	l.now = func() time.Time { return time.Unix(0, 0) }
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if l.Take("app", 1000, 1) {
					mu.Lock()
					granted++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if granted != 1000 {
		t.Fatalf("granted %d, want 1000", granted)
	}
}
