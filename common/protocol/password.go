package protocol

import (
	"crypto/sha256"
	"crypto/subtle"
)

// ConstantTimePasswordEqual compares two passwords in constant time regardless
// of length by hashing both with SHA-256 first.
func ConstantTimePasswordEqual(stored, input string) bool {
	storedHash := sha256.Sum256([]byte(stored))
	inputHash := sha256.Sum256([]byte(input))
	return subtle.ConstantTimeCompare(storedHash[:], inputHash[:]) == 1
}
