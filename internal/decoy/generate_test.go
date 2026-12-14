package decoy

import "testing"

// Phase 2 finding: generators seeded from the clock produced the same
// canary values when created at the same instant, and predictable values
// in general.
func TestGeneratorsAreUnpredictable(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		v := NewGenerator("canary.example.org").Email()
		if seen[v] {
			t.Fatalf("repeated canary value after %d generators", i)
		}
		seen[v] = true
	}
}
