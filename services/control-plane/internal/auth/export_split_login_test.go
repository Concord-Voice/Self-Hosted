package auth

import (
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/argon2"
)

// CountArgon2 counts the Argon2id computations of the running test.
func CountArgon2(t *testing.T) *atomic.Int32 {
	t.Helper()
	count := new(atomic.Int32)
	deriveArgon2ID = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		count.Add(1)
		return argon2.IDKey(password, salt, time, memory, threads, keyLen)
	}
	t.Cleanup(func() { deriveArgon2ID = argon2.IDKey })
	return count
}
