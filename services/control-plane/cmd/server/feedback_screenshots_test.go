package main

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/feedbackscreenshots"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestNewScreenshotWorkerExpiresOnlyOnTheHostedService(t *testing.T) {
	storePath := t.TempDir()
	hosted, watermark := newScreenshotWorker(nil, &config.Config{
		InstanceType: "saas", StorageDiskPath: storePath,
		GitHubFeedback: config.GitHubFeedbackConfig{Repo: "example/feedback"},
	}, logger.New("test"))
	require.NotNil(t, hosted.Copied)
	require.Equal(t, feedbackscreenshots.HostedRetention, hosted.Retention)
	require.Equal(t, storePath, reflect.ValueOf(watermark).Elem().FieldByName("storePath").String())
	require.False(t, reflect.ValueOf(watermark).Elem().FieldByName("selfHosted").Bool(), "the hosted service refuses writes on a full disk")

	withoutRepository, _ := newScreenshotWorker(nil, &config.Config{InstanceType: "saas"}, logger.New("test"))
	require.Equal(t, feedbackscreenshots.HostedRetention, withoutRepository.Retention)
	require.Nil(t, withoutRepository.Copied)

	selfHosted, watermark := newScreenshotWorker(nil, &config.Config{InstanceType: "self-hosted"}, logger.New("test"))
	require.Zero(t, selfHosted.Retention)
	require.Nil(t, selfHosted.Copied)
	require.True(t, reflect.ValueOf(watermark).Elem().FieldByName("selfHosted").Bool())
}
