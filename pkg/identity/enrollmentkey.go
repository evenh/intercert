package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// enrollmentKeySize is the number of random bytes in an enrollment key.
const enrollmentKeySize = 32

// NewEnrollmentKey returns a new random enrollment key and its hash for the server
// configuration or the admin API.
func NewEnrollmentKey() (string, string) {
	b := make([]byte, enrollmentKeySize)
	_, _ = rand.Read(b) // rand.Read never returns an error.
	key := base64.RawURLEncoding.EncodeToString(b)
	return key, HashEnrollmentKey(key)
}

// HashEnrollmentKey returns the hex SHA-256 of key. The server configuration holds only this
// hash. A fast hash is sufficient, because a key has 256 random bits.
func HashEnrollmentKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}
