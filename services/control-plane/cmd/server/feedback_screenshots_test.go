package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/feedbackscreenshots"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestNewScreenshotWorkerSetsEachEditionsLimit(t *testing.T) {
	storePath := t.TempDir()
	hosted, watermark := newScreenshotWorker(nil, &config.Config{
		InstanceType: "saas", StorageDiskPath: storePath,
		GitHubFeedback: config.GitHubFeedbackConfig{Repo: "example/feedback"},
	}, nil, logger.New("test"))
	require.NotNil(t, hosted.Copied)
	require.Zero(t, hosted.SubmittedLimit)
	require.Equal(t, feedbackscreenshots.HostedRetention, hosted.Retention)
	require.Equal(t, storePath, reflect.ValueOf(watermark).Elem().FieldByName("storePath").String())
	require.False(t, reflect.ValueOf(watermark).Elem().FieldByName("selfHosted").Bool(), "the hosted service refuses writes on a full disk")

	withoutRepository, _ := newScreenshotWorker(nil, &config.Config{InstanceType: "saas"}, nil, logger.New("test"))
	require.Equal(t, feedbackscreenshots.HostedRetention, withoutRepository.Retention)
	require.Nil(t, withoutRepository.Copied)

	selfHosted, watermark := newScreenshotWorker(nil, &config.Config{InstanceType: "self-hosted"}, nil, logger.New("test"))
	require.Equal(t, 45*24*time.Hour, selfHosted.SubmittedLimit)
	require.Zero(t, selfHosted.Retention)
	require.Nil(t, selfHosted.Copied)
	require.Nil(t, hosted.Remove)
	unknown := "unknown"
	require.ErrorIs(t, selfHosted.Remove(t.Context(), &unknown, "key"), storage.ErrBackendUnavailable)
	require.True(t, reflect.ValueOf(watermark).Elem().FieldByName("selfHosted").Bool())
}

func TestSelfHostedScreenshotWorkerDeletesFromTheRecordedStore(t *testing.T) {
	deleted := make(chan string, 1)
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted <- r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3.Close()
	cfg := &config.Config{
		InstanceType:   "self-hosted",
		StorageBackend: "minio", StorageEndpoint: strings.TrimPrefix(s3.URL, "http://"),
		StorageRegion: "us-east-1", StorageAccessKey: "test-access", StorageSecretKey: "test-secret", // pragma: allowlist secret
		StorageBucket: "concord-media",
	}
	log := logger.New("test")
	store, err := storage.New(cfg, log)
	require.NoError(t, err)
	worker, _ := newScreenshotWorker(nil, cfg, storage.NewRegistry(cfg, store, log), log)
	require.NoError(t, worker.Remove(t.Context(), nil, "feedback-screenshots/one"))
	require.Equal(t, "/concord-media/feedback-screenshots/one", <-deleted)
}
