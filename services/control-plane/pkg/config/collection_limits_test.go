package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_CollectionLimitsEnabled(t *testing.T) {
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("COLLECTION_LIMITS_ENABLED", "true")

	t.Run("defaults disabled when absent", func(t *testing.T) {
		t.Setenv("COLLECTION_LIMITS_ENABLED", "")
		require.NoError(t, os.Unsetenv("COLLECTION_LIMITS_ENABLED"))

		cfg, err := Load()
		require.NoError(t, err)
		assert.False(t, cfg.CollectionLimitsEnabled)
	})

	t.Run("explicit true enables enforcement", func(t *testing.T) {
		cfg, err := Load()
		require.NoError(t, err)
		assert.True(t, cfg.CollectionLimitsEnabled)
	})
}
