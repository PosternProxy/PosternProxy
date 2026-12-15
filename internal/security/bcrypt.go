package security

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// bcryptCost is the cost every shipped binary hashes with.
const bcryptCost = 12

// BcryptHash hashes a plaintext password with cost 12.
func BcryptHash(plaintext string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plaintext), hashCost(testing.Testing()))
	return string(b), err
}

// hashCost returns bcryptCost, or bcrypt's minimum cost inside a go test
// binary. testing.Testing reports true only in binaries built by go test, so
// shipped binaries always hash at bcryptCost. At cost 12 under the race
// detector, hashing dominated the test suite's run time; verification reads
// the cost from each stored hash, so stored hashes are unaffected.
func hashCost(inTestBinary bool) int {
	if inTestBinary {
		return bcrypt.MinCost
	}
	return bcryptCost
}

// BcryptCompare returns nil if plaintext matches the bcrypt hash.
func BcryptCompare(hash, plaintext string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plaintext))
}
