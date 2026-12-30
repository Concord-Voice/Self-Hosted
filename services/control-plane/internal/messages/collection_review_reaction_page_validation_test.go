package messages

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	reactionPageReviewViewer  = "00000000-0000-4000-8000-000000000001"
	reactionPageReviewMessage = "00000000-0000-4000-8000-000000000002"
)

func TestCollectionReviewReactionPageValidationContract(t *testing.T) {
	codecContext := collection.WithCodec(context.Background(), collection.NewCodec("reaction-page-review-key"))
	cases := []struct {
		name                 string
		query                string
		wantValid, wantUsers bool
		wantEnabled          bool
		wantLimit            int
		wantStatus           int
		wantError            string
	}{
		{name: "legacy request stays compatible", wantValid: true, wantStatus: http.StatusOK},
		{name: "negotiated summary", query: "page=v1", wantValid: true, wantEnabled: true, wantLimit: collection.ReactionLimit, wantStatus: http.StatusOK},
		{name: "negotiated users view", query: "page=v1&view=users&emoji=%F0%9F%91%8D", wantValid: true, wantUsers: true, wantEnabled: true, wantLimit: collection.DefaultLimit, wantStatus: http.StatusOK},
		{name: "custom emoji users view", query: "page=v1&view=users&emoji=custom%3A00000000-0000-4000-8000-000000000003", wantValid: true, wantUsers: true, wantEnabled: true, wantLimit: collection.DefaultLimit, wantStatus: http.StatusOK},
		{name: "duplicate view", query: "page=v1&view=users&view=users&emoji=%F0%9F%91%8D", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "duplicate emoji", query: "page=v1&view=users&emoji=%F0%9F%91%8D&emoji=%F0%9F%98%80", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "view without page", query: "view=users&emoji=%F0%9F%91%8D", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "emoji without view", query: "page=v1&emoji=%F0%9F%91%8D", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "wrong view", query: "page=v1&view=summary&emoji=%F0%9F%91%8D", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "empty emoji", query: "page=v1&view=users&emoji=", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "whitespace emoji", query: "page=v1&view=users&emoji=%20", wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
		{name: "overlong emoji", query: "page=v1&view=users&emoji=" + strings.Repeat("%F0%9F%91%8D", 65), wantStatus: http.StatusBadRequest, wantError: "Invalid collection page"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			path := "/reactions"
			if tc.query != "" {
				path += "?" + tc.query
			}
			c.Request = httptest.NewRequest(http.MethodGet, path, nil).WithContext(codecContext)

			page, users, valid := reactionPage(c, reactionPageReviewViewer, reactionPageReviewMessage)
			assert.Equal(t, tc.wantValid, valid)
			if !valid {
				assert.Equal(t, tc.wantStatus, recorder.Code)
				var body map[string]any
				require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
				assert.Equal(t, tc.wantError, body["error"])
				return
			}
			assert.Equal(t, tc.wantUsers, users)
			assert.Equal(t, tc.wantEnabled, page.Enabled)
			if tc.wantEnabled {
				assert.Equal(t, tc.wantLimit, page.Limit)
			}
			assert.Equal(t, tc.wantStatus, recorder.Code)
		})
	}
}
