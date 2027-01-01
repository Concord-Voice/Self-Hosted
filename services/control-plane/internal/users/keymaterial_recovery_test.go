package users

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResetKeyMaterialForRecoveryTx_Guards(t *testing.T) {
	ctx := context.Background()

	t.Run("nil tx fails closed", func(t *testing.T) {
		err := ResetKeyMaterialForRecoveryTx(ctx, nil, "user-123", []byte("wrapped"), []byte("salt"), "argon2id", []byte("pub"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing transaction or user id")
	})

	t.Run("empty user id fails closed", func(t *testing.T) {
		err := ResetKeyMaterialForRecoveryTx(ctx, nil, "", []byte("wrapped"), []byte("salt"), "argon2id", []byte("pub"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing transaction or user id")
	})
}
