package privacy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type erasureHistoryJSONFixture struct {
	HistoryAction    string `json:"history_action"`
	ContextDecisions []struct {
		ContextID string `json:"context_id"`
		Revision  string `json:"revision"`
	} `json:"context_decisions"`
}

func TestDecodeErasureHistoryJSONObject_AcceptsOneExactObject(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"history_action":"keep_eligible","context_decisions":[{"context_id":"context-1","revision":"r1"}]}`))
	response := httptest.NewRecorder()
	var got erasureHistoryJSONFixture

	require.NoError(t, decodeErasureHistoryJSONObject(request, response, &got))
	assert.Equal(t, "keep_eligible", got.HistoryAction)
	require.Len(t, got.ContextDecisions, 1)
	assert.Equal(t, "context-1", got.ContextDecisions[0].ContextID)
}

func TestDecodeErasureHistoryJSONObject_RejectsAmbiguousOrMalformedInput(t *testing.T) {
	tooLarge := `{"history_action":"` + strings.Repeat("x", int(maxErasureHistoryRequestBytes)) + `"}`
	for name, body := range map[string]string{
		"top level array":       `[]`,
		"top level null":        `null`,
		"nested null":           `{"history_action":"keep_eligible","context_decisions":[{"context_id":null,"revision":"r1"}]}`,
		"duplicate outer key":   `{"history_action":"keep_eligible","history_action":"purge_authored","context_decisions":[]}`,
		"duplicate nested key":  `{"history_action":"keep_eligible","context_decisions":[{"context_id":"one","context_id":"two","revision":"r1"}]}`,
		"unknown key":           `{"history_action":"keep_eligible","context_decisions":[],"clientId":"ignored"}`,
		"incorrectly cased key": `{"history_action":"keep_eligible","context_decisions":[],"History_Action":"purge_authored"}`,
		"trailing document":     `{"history_action":"keep_eligible","context_decisions":[]} {}`,
		"too large":             tooLarge,
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			response := httptest.NewRecorder()
			var got erasureHistoryJSONFixture
			err := decodeErasureHistoryJSONObject(request, response, &got)
			require.ErrorIs(t, err, errInvalidErasureHistoryJSON)
		})
	}
}
