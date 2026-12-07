package protocol

import "testing"

func TestConstantTimePasswordEqual(t *testing.T) {
	tests := []struct {
		name  string
		a, b  string
		equal bool
	}{
		{"exact match", "secret123", "secret123", true},
		{"empty match", "", "", true},
		{"different same len", "secret123", "secret124", false},
		{"different len", "short", "much-longer-password", false},
		{"empty vs non-empty", "", "x", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ConstantTimePasswordEqual(tc.a, tc.b); got != tc.equal {
				t.Fatalf("ConstantTimePasswordEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.equal)
			}
		})
	}
}
