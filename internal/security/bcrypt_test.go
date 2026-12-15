package security

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestShippedBinariesHashAtCost12 pins the production cost. Lowering it, or
// letting the test-binary cost reach shipped binaries, must fail here.
func TestShippedBinariesHashAtCost12(t *testing.T) {
	if got := hashCost(false); got != 12 {
		t.Fatalf("shipped binaries hash at cost %d, want 12", got)
	}
	if got := hashCost(true); got != bcrypt.MinCost {
		t.Fatalf("test binaries hash at cost %d, want bcrypt.MinCost", got)
	}
}

func TestBcryptRoundTrip(t *testing.T) {
	hash, err := BcryptHash("round-trip-value")
	if err != nil {
		t.Fatal(err)
	}
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost != bcrypt.MinCost {
		t.Fatalf("test binary hash cost = %d, %v; want bcrypt.MinCost", cost, err)
	}
	if err := BcryptCompare(hash, "round-trip-value"); err != nil {
		t.Fatalf("matching value rejected: %v", err)
	}
	if err := BcryptCompare(hash, "other-value"); err == nil {
		t.Fatal("different value accepted")
	}
}
