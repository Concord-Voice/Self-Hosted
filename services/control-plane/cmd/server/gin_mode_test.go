package main

import (
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestConfigureGinModeAlwaysUsesReleaseMode(t *testing.T) {
	for _, environment := range []string{"development", "production"} {
		t.Run(environment, func(t *testing.T) {
			gin.SetMode(gin.DebugMode)
			configureGinMode()
			assert.Equal(t, gin.ReleaseMode, gin.Mode())
		})
	}
}
