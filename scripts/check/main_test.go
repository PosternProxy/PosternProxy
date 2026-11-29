package main

import "testing"

// TestOnProtectedBranchWithChanges pins the branch-guard decision: it fires only
// on a protected branch with tracked changes, and the override always suppresses.
func TestOnProtectedBranchWithChanges(t *testing.T) {
	cases := []struct {
		name     string
		branch   string
		dirty    bool
		override bool
		want     bool
	}{
		{"master with changes fires", "master", true, false, true},
		{"main with changes fires", "main", true, false, true},
		{"master clean passes", "master", false, false, false},
		{"feature branch with changes passes", "feature/x", true, false, false},
		{"detached head passes", "HEAD", true, false, false},
		{"override suppresses on master", "master", true, true, false},
	}
	for _, c := range cases {
		if got := onProtectedBranchWithChanges(c.branch, c.dirty, c.override); got != c.want {
			t.Errorf("%s: onProtectedBranchWithChanges(%q, %v, %v) = %v, want %v",
				c.name, c.branch, c.dirty, c.override, got, c.want)
		}
	}
}
