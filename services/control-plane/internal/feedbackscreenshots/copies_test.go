package feedbackscreenshots

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRepositoryCopies(t *testing.T) {
	png, jpg, missing, limited, moved, broken := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	prefix := "/example/feedback/screenshots/"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case prefix + png.String() + ".png", prefix + jpg.String() + ".jpg":
			w.WriteHeader(http.StatusOK)
		case prefix + limited.String() + ".png":
			w.WriteHeader(http.StatusTooManyRequests)
		case prefix + moved.String() + ".png":
			http.Redirect(w, r, prefix+png.String()+".png", http.StatusFound)
		case prefix + broken.String() + ".png":
			w.Header().Set("Location", "http://host:bad"+r.URL.Path)
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	copied := repositoryCopies(server.URL, "example/feedback")
	for id, want := range map[uuid.UUID]bool{png: true, jpg: true, missing: false} {
		got, err := copied(context.Background(), id)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, id := range []uuid.UUID{limited, moved, broken} {
		got, err := copied(context.Background(), id)
		require.Error(t, err, "only a definite answer counts")
		require.False(t, got)
		require.NotContains(t, err.Error(), id.String(), "the UUID opens the original")
	}
	server.Close()
	_, err := copied(context.Background(), missing)
	require.Error(t, err)
	require.NotContains(t, err.Error(), missing.String(), "the UUID opens the original")
	_, err = repositoryCopies(server.URL, "example/feed%zz")(context.Background(), missing)
	require.Error(t, err)
	require.NotContains(t, err.Error(), missing.String(), "an address that does not parse stays out too")
	require.NotNil(t, RepositoryCopies("example/feedback"))
}
