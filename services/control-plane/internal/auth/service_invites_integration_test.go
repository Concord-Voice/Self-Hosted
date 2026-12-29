package auth_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func setupSelfHostedInviteServer(t *testing.T) (*testhelpers.TestServer, *serviceinvites.Service) {
	t.Helper()
	t.Setenv("INSTANCE_TYPE", "self-hosted")
	ts := setupTS(t)
	id, err := database.EnsureServerIdentity(context.Background(), ts.DB, "")
	require.NoError(t, err)
	return ts, serviceinvites.NewService(ts.DB, id.PublicServiceID)
}

func TestRegister_SelfHostedInviteEnforcementAndBootstrap(t *testing.T) {
	ts, svc := setupSelfHostedInviteServer(t)
	ctx := context.Background()

	// Missing invite -> 403 service_invite_required.
	w := ts.DoRequest(http.MethodPost, pathRegister, registerPayload(), nil)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "service_invite_required")

	// Invalid invite -> 403 service_invite_invalid.
	badPayload := registerPayload()
	badPayload["service_invite_code"] = "cvsi1.m.invalid.invalid"
	w = ts.DoRequest(http.MethodPost, pathRegister, badPayload, nil)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "service_invite_invalid")

	// Valid owner_bootstrap invite -> register 201 -> confirm 200 -> owner role granted.
	issued, err := svc.Issue(ctx, serviceinvites.IssueRequest{
		Kind:  serviceinvites.KindOwnerBootstrap,
		TTL:   time.Hour,
		Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)

	payload := registerPayload()
	payload["service_invite_code"] = issued.Code
	w = ts.DoRequest(http.MethodPost, pathRegister, payload, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var regResp struct {
		PendingID string `json:"pending_id"`
	}
	testhelpers.ParseJSON(t, w, &regResp)
	code := testhelpers.FetchVerificationCode(t, ts, regResp.PendingID)

	w = ts.DoRequest(http.MethodPost, "/api/v1/auth/register/confirm", map[string]string{
		"pending_id": regResp.PendingID,
		"code":       code,
	}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var confirmResp struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	testhelpers.ParseJSON(t, w, &confirmResp)
	uid, err := uuid.Parse(confirmResp.User.ID)
	require.NoError(t, err)
	allowed, role, err := svc.HasInviteAuthority(ctx, uid)
	require.NoError(t, err)
	assert.True(t, allowed)
	assert.Equal(t, serviceinvites.RoleOwner, role)
}

func TestRegister_SelfHostedAbandonReleasesInvite(t *testing.T) {
	ts, svc := setupSelfHostedInviteServer(t)
	ctx := context.Background()

	issued, err := svc.Issue(ctx, serviceinvites.IssueRequest{
		Kind:  serviceinvites.KindMember,
		TTL:   time.Hour,
		Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)

	payload := registerPayload()
	payload["service_invite_code"] = issued.Code
	w := ts.DoRequest(http.MethodPost, pathRegister, payload, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var regResp struct {
		PendingID string `json:"pending_id"`
	}
	testhelpers.ParseJSON(t, w, &regResp)

	// Abandon pending registration -> releases reservation.
	w = ts.DoRequest(http.MethodDelete, pathRegister+"/"+regResp.PendingID, nil, nil)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	// Re-registering with the SAME invite code succeeds.
	payload2 := registerPayload()
	payload2["service_invite_code"] = issued.Code
	w = ts.DoRequest(http.MethodPost, pathRegister, payload2, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
}
