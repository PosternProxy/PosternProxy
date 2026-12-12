package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math/big"
	"strings"
)

func NewRecoveryCodes() ([]string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	codes := make([]string, 10)
	for i := range codes {
		var b strings.Builder
		for j := 0; j < 10; j++ {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if err != nil {
				return nil, err
			}
			if j == 5 {
				b.WriteByte('-')
			}
			b.WriteByte(alphabet[n.Int64()])
		}
		codes[i] = b.String()
	}
	return codes, nil
}

func RecoveryCodeHash(code string) string {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(code)), "-", "")
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func RecoveryCodeMatches(hash, code string) bool {
	return subtle.ConstantTimeCompare([]byte(hash), []byte(RecoveryCodeHash(code))) == 1
}
