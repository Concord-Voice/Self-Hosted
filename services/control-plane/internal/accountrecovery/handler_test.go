package accountrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// --- Minimal scriptable fake database/sql/driver for handler unit tests ---

type fakeResult struct {
	affected int64
}

func (r fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (r fakeResult) RowsAffected() (int64, error) { return r.affected, nil }

type fakeRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

type fakeDBState struct {
	mu      sync.Mutex
	queryFn func(query string, args []driver.NamedValue) (driver.Rows, error)
	execFn  func(query string, args []driver.NamedValue) (driver.Result, error)
	commits int
}

type fakeConnector struct {
	state *fakeDBState
}

func (c *fakeConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeConn{state: c.state}, nil
}
func (c *fakeConnector) Driver() driver.Driver { return nil }

type fakeConn struct {
	state *fakeDBState
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return &fakeTx{state: c.state}, nil }
func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &fakeTx{state: c.state}, nil
}
func (c *fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	fn := c.state.queryFn
	c.state.mu.Unlock()
	if fn != nil {
		return fn(query, args)
	}
	return &fakeRows{}, nil
}
func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	fn := c.state.execFn
	c.state.mu.Unlock()
	if fn != nil {
		return fn(query, args)
	}
	return fakeResult{affected: 1}, nil
}

type fakeTx struct {
	state *fakeDBState
}

func (t *fakeTx) Commit() error {
	t.state.mu.Lock()
	t.state.commits++
	t.state.mu.Unlock()
	return nil
}
func (t *fakeTx) Rollback() error { return nil }

func newFakeDB(t *testing.T, state *fakeDBState) *sql.DB {
	t.Helper()
	db := sql.OpenDB(&fakeConnector{state: state})
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// --- Row builders matching package scan order ---

var testNow = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func testHMACKey() []byte {
	k := sha256.Sum256([]byte("test-hmac-key"))
	return k[:]
}

func testSnapshotRows() *fakeRows {
	return &fakeRows{
		cols: []string{
			"id", "user_id", "trigger_kind",
			"old_username", "old_primary_email", "new_primary_email",
			"old_primary_email_norm", "new_primary_email_norm",
			"old_password_hash", "old_credential_descriptor",
			"old_wrapped_private_key", "old_key_derivation_salt",
			"old_key_derivation_alg", "old_public_key",
			"backup_emails_snapshot", "mfa_methods_snapshot",
			"totp_secret_enc", "totp_secret_nonce", "totp_key_version", "totp_last_used_step",
			"backup_codes_hash", "backup_codes_used",
			"webauthn_credentials_snapshot",
			"phone_factor_id", "phone_factor_revision", "phone_ciphertext", "phone_nonce",
			"phone_encryption_key_version", "phone_destination_digest", "phone_selected_route",
			"sso_identities_snapshot",
			"expires_at", "consumed_at", "created_at",
		},
		data: [][]driver.Value{{
			"snap-1", "user-1", "email_change",
			"alice", "alice@example.com", "evil@example.com",
			"alice@example.com", "evil@example.com",
			"hash", nil,
			nil, nil,
			nil, nil,
			[]byte("[]"), "{totp}",
			[]byte("enc"), []byte("nonce"), int64(1), nil,
			"{}", "{}",
			[]byte("[]"),
			nil, nil, nil, nil,
			nil, nil, nil,
			[]byte("[]"),
			testNow.Add(24 * time.Hour), nil, testNow,
		}},
	}
}

func testPortalSessionRows(crucibleAt, passwordAt any) *fakeRows {
	devHash := sha256.Sum256([]byte("device-1"))
	return &fakeRows{
		cols: []string{
			"id", "user_id", "snapshot_id", "device_credential_hash", "credential_epoch",
			"purpose", "crucible_verified_at", "password_remediated_at",
			"origin_ip", "user_agent", "last_seen_at", "revoked_at", "expires_at", "created_at",
		},
		data: [][]driver.Value{{
			"ps-1", "user-1", "snap-1", devHash[:], "00000000000000000000000000000001",
			"containment", crucibleAt, passwordAt,
			"127.0.0.1", "test-agent", testNow, nil, testNow.Add(30 * time.Minute), testNow,
		}},
	}
}

func testBudgetRow(allowed bool) *fakeRows {
	if allowed {
		return &fakeRows{
			cols: []string{"attempts", "locked_until", "allowed"},
			data: [][]driver.Value{{int64(1), nil, true}},
		}
	}
	return &fakeRows{
		cols: []string{"attempts", "locked_until", "allowed"},
		data: [][]driver.Value{{int64(5), testNow.Add(30 * time.Minute), false}},
	}
}

func newJSONReq(t *testing.T, method, target string, body any) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode req: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode response JSON %q: %v", rec.Body.String(), err)
	}
	return m
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

type recordedEvent struct {
	reason, outcome, severity, route, evidenceRef string
}

// --- Tests ---

func TestPortalHandler_ContainmentConfirm_UniformFailure(t *testing.T) {
	const wantBody = `{"error_code":"recovery_containment_failed","error":"Unable to start account recovery."}` + "\n"

	cases := []struct {
		name     string
		body     map[string]any
		budgetOK bool
		hasSnap  bool
		pwOK     bool
		mfaOK    bool
	}{
		{
			name:     "missing_fields",
			body:     map[string]any{"email": "alice@example.com"},
			budgetOK: true, hasSnap: true, pwOK: true, mfaOK: true,
		},
		{
			name:     "budget_locked",
			body:     map[string]any{"email": "alice@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456"},
			budgetOK: false, hasSnap: true, pwOK: true, mfaOK: true,
		},
		{
			name:     "snapshot_not_found",
			body:     map[string]any{"email": "nobody@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456"},
			budgetOK: true, hasSnap: false, pwOK: true, mfaOK: true,
		},
		{
			name:     "wrong_password",
			body:     map[string]any{"email": "alice@example.com", "old_password": "bad", "mfa_method": "totp", "mfa_code": "123456"},
			budgetOK: true, hasSnap: true, pwOK: false, mfaOK: true,
		},
		{
			name:     "wrong_mfa",
			body:     map[string]any{"email": "alice@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "000000"},
			budgetOK: true, hasSnap: true, pwOK: true, mfaOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dummyCalls atomic.Int32
			var events []recordedEvent

			state := &fakeDBState{
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.Contains(q, "account_recovery_attempt_budgets"):
						return testBudgetRow(tc.budgetOK), nil
					case strings.Contains(q, "FROM account_recovery_snapshots"):
						if !tc.hasSnap {
							return &fakeRows{}, nil
						}
						return testSnapshotRows(), nil
					default:
						return &fakeRows{}, nil
					}
				},
			}
			h := NewPortalHandler(PortalHandlerDeps{
				DB:                newFakeDB(t, state),
				HMACKey:           testHMACKey(),
				VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return tc.pwOK },
				VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
					return tc.mfaOK, nil
				},
				DummyArgon2Work: func() { dummyCalls.Add(1) },
				EmitEvent: func(reason, outcome, severity, route, ref string) {
					events = append(events, recordedEvent{reason, outcome, severity, route, ref})
				},
				SecureCookies: true,
			})

			rec := httptest.NewRecorder()
			h.ContainmentConfirm(rec, newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/containment/confirm", tc.body))

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
			}
			assertNoStore(t, rec)
			if rec.Body.String() != wantBody {
				t.Fatalf("body = %q, want exact %q", rec.Body.String(), wantBody)
			}
			if dummyCalls.Load() != 1 {
				t.Fatalf("DummyArgon2Work calls = %d, want 1", dummyCalls.Load())
			}
			if len(events) != 1 || events[0].reason != string(securityevent.ReasonRecoveryContainmentDenied) {
				t.Fatalf("events = %+v, want single %s", events, securityevent.ReasonRecoveryContainmentDenied)
			}
		})
	}
}

func TestPortalHandler_ContainmentConfirm_SuccessBrowserVsNative(t *testing.T) {
	run := func(t *testing.T, origin string) (map[string]any, []*http.Cookie, bool, []recordedEvent) {
		t.Helper()
		var evicted bool
		var events []recordedEvent
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(true), nil
				case strings.Contains(q, "SELECT id FROM account_recovery_snapshots"):
					return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"snap-1"}}}, nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "SELECT id FROM users"):
					return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"user-1"}}}, nil
				case strings.Contains(q, "SELECT state FROM account_recovery_states"):
					return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
				case strings.Contains(q, "INSERT INTO recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
			VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
				return true, nil
			},
			RotateEpochAndRevoke: func(context.Context, *sql.Tx, string) (string, error) {
				return "00000000000000000000000000000002", nil
			},
			PostCommitEvict: func(context.Context, string) { evicted = true },
			EmitEvent: func(reason, outcome, severity, route, ref string) {
				events = append(events, recordedEvent{reason, outcome, severity, route, ref})
			},
			SecureCookies: true,
		})

		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/containment/confirm", map[string]any{
			"email": "alice@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456",
		})
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		h.ContainmentConfirm(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		assertNoStore(t, rec)
		return decodeMap(t, rec), rec.Result().Cookies(), evicted, events
	}

	t.Run("browser_with_origin", func(t *testing.T) {
		body, cookies, evicted, events := run(t, "https://concordvoice.chat")
		if !evicted {
			t.Fatal("expected PostCommitEvict to be called")
		}
		if _, hasTok := body["portal_session_token"]; hasTok {
			t.Fatal("browser response must not leak raw portal_session_token")
		}
		var sawPortal, sawDevice bool
		for _, c := range cookies {
			if c.Name == PortalSessionCookieName && c.HttpOnly && c.Secure && c.SameSite == http.SameSiteStrictMode {
				sawPortal = true
			}
			if c.Name == DeviceCredentialCookieName && c.HttpOnly && c.Secure && c.SameSite == http.SameSiteStrictMode && c.Path == recoveryPortalCookiePath {
				sawDevice = true
			}
		}
		if !sawPortal || !sawDevice {
			t.Fatalf("expected strict portal cookie & strict scoped device cookie (path=%s), got %+v", recoveryPortalCookiePath, cookies)
		}
		if len(events) != 1 || events[0].reason != string(securityevent.ReasonRecoveryContainmentStarted) {
			t.Fatalf("events = %+v", events)
		}
	})

	t.Run("native_without_origin", func(t *testing.T) {
		body, _, _, _ := run(t, "")
		tok, ok := body["portal_session_token"].(string)
		if !ok || tok == "" {
			t.Fatalf("expected portal_session_token for native client, got %+v", body)
		}
		devTok, ok := body["device_token"].(string)
		if !ok || devTok == "" {
			t.Fatalf("expected device_token for native client, got %+v", body)
		}
	})
}

func TestPortalHandler_ContainmentDescriptor(t *testing.T) {
	state := &fakeDBState{
		queryFn: func(_ string, _ []driver.NamedValue) (driver.Rows, error) {
			return &fakeRows{}, nil
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{
		DB: newFakeDB(t, state),
		DescriptorLookup: func(_ context.Context, _ string, snap *SnapshotRow) (any, error) {
			return map[string]any{"realm": "synthetic", "matched": snap != nil}, nil
		},
	})
	rec := httptest.NewRecorder()
	h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/containment/descriptor", map[string]any{
		"email": "alice@example.com",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec)
	m := decodeMap(t, rec)
	desc, ok := m["descriptor"].(map[string]any)
	if !ok {
		t.Fatalf("expected descriptor object, got %+v", m)
	}
	if matched, ok := desc["matched"].(bool); !ok || matched {
		t.Fatalf("expected matched=false, got %+v", desc)
	}
}

func TestPortalHandler_HTTPHardening(t *testing.T) {
	h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{})})

	t.Run("wrong_content_type", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/portal/containment/descriptor", strings.NewReader(`{"email":"a@b.com"}`))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("status = %d, want 415", rec.Code)
		}
		assertNoStore(t, rec)
	})

	t.Run("unknown_json_field", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/containment/descriptor", map[string]any{
			"email": "a@b.com", "extra": true,
		}))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("default_4kib_cap", func(t *testing.T) {
		oversized := strings.Repeat("a", 5*1024)
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/containment/descriptor", map[string]any{
			"email": oversized,
		}))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 for >4KiB body", rec.Code)
		}
	})

	t.Run("trailing_json_token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/portal/containment/descriptor", strings.NewReader(`{"email":"a@b.com"}{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("query_param_token_rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/recovery/portal/status?token=secret", nil)
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 when token passed via query param", rec.Code)
		}
	})
}

func TestPortalHandler_CookieAndHeaderAuth_AndStatus(t *testing.T) {
	state := &fakeDBState{
		queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(q, "FROM recovery_portal_sessions") {
				return testPortalSessionRows(testNow, nil), nil
			}
			return &fakeRows{
				cols: []string{"state", "crucible_stage", "crucible_required_channels", "crucible_channels_verified", "post_recovery_until"},
				data: [][]driver.Value{{"in_recovery", "channels_verified", "{primary_email}", "{primary_email}", nil}},
			}, nil
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})

	t.Run("cookie_auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/recovery/portal/status", nil)
		req.AddCookie(&http.Cookie{Name: PortalSessionCookieName, Value: "tok", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		assertNoStore(t, rec)
		m := decodeMap(t, rec)
		if st, ok := m["state"].(string); !ok || st != "in_recovery" {
			t.Fatalf("state = %+v", m["state"])
		}
	})

	t.Run("header_auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/recovery/portal/status", nil)
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})
}

func TestPortalHandler_CrucibleGateOnRemediation(t *testing.T) {
	state := &fakeDBState{
		queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(q, "FROM recovery_portal_sessions") {
				return testPortalSessionRows(nil, nil), nil
			}
			return &fakeRows{}, nil
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state), HMACKey: testHMACKey()})

	assertForbidden := func(name string, fn http.HandlerFunc, req *http.Request) {
		t.Run(name, func(t *testing.T) {
			req.Header.Set(PortalSessionHeaderName, "tok")
			rec := httptest.NewRecorder()
			fn(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body=%s", rec.Code, rec.Body.String())
			}
			m := decodeMap(t, rec)
			if code, ok := m["error_code"].(string); !ok || code != errCodeCrucibleRequired {
				t.Fatalf("error_code = %+v, want %s", m["error_code"], errCodeCrucibleRequired)
			}
		})
	}

	assertForbidden("summary", h.RemediationSummary, httptest.NewRequest(http.MethodGet, "/x", nil))
	assertForbidden("email", h.RemediationEmail, newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore_primary": true}))
	assertForbidden("phone", h.RemediationPhone, newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore": true}))
	assertForbidden("password", h.RemediationPassword, newJSONReq(t, http.MethodPost, "/x", map[string]any{"new_password": "new"}))
	assertForbidden("mfa", h.RemediationMFA, newJSONReq(t, http.MethodPost, "/x", map[string]any{"action": "add"}))
	assertForbidden("ioc", h.RemediationIOC, newJSONReq(t, http.MethodPost, "/x", map[string]any{"kind": "session", "value": "s1"}))
	assertForbidden("complete", h.CompleteRecovery, newJSONReq(t, http.MethodPost, "/x", map[string]any{"affirm_reviewed_items": true, "affirm_sessions_reviewed": true}))
}

func testInRecoveryExistsRow(inRecovery bool) *fakeRows {
	return &fakeRows{
		cols: []string{"exists"},
		data: [][]driver.Value{{inRecovery}},
	}
}

func TestPortalHandler_CrucibleReverifySendVerify(t *testing.T) {
	t.Run("reverify_success", func(t *testing.T) {
		var events []recordedEvent
		var resetCalled atomic.Bool
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(true), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				default:
					return &fakeRows{}, nil
				}
			},
			execFn: func(q string, args []driver.NamedValue) (driver.Result, error) {
				if strings.Contains(q, "DELETE FROM account_recovery_attempt_budgets") && len(args) == 3 && args[2].Value == string(BudgetScopeCrucible) {
					resetCalled.Store(true)
				}
				return fakeResult{affected: 1}, nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
			VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
				return true, nil
			},
			EmitEvent: func(reason, outcome, severity, route, ref string) {
				events = append(events, recordedEvent{reason, outcome, severity, route, ref})
			},
		})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/crucible/reverify", map[string]any{
			"old_password": "pw", "mfa_method": "totp", "mfa_code": "123456",
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "dev-2")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if !resetCalled.Load() {
			t.Fatal("expected BudgetScopeCrucible reset on reverify success")
		}
		if len(events) != 1 || events[0].reason != string(securityevent.ReasonRecoveryCrucibleVerified) {
			t.Fatalf("events = %+v", events)
		}
	})

	t.Run("reverify_budget_locked", func(t *testing.T) {
		var dummyCalls atomic.Int32
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(false), nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:              newFakeDB(t, state),
			HMACKey:         testHMACKey(),
			DummyArgon2Work: func() { dummyCalls.Add(1) },
		})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/crucible/reverify", map[string]any{
			"old_password": "pw", "mfa_method": "totp", "mfa_code": "123456",
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "dev-2")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
		}
		if dummyCalls.Load() != 1 {
			t.Fatalf("DummyArgon2Work calls = %d, want 1", dummyCalls.Load())
		}
	})

	t.Run("send_code_success_and_invalid_channel", func(t *testing.T) {
		var sentCode string
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "INSERT INTO account_recovery_crucible_challenges"):
					return &fakeRows{
						cols: []string{"id", "user_id", "portal_session_id", "snapshot_id", "channel", "destination_digest", "send_count", "failed_attempts", "verified_at", "consumed_at", "expires_at", "created_at", "updated_at"},
						data: [][]driver.Value{{"ch-1", "user-1", "ps-1", "snap-1", "primary_email", nil, int64(1), int64(0), nil, nil, testNow.Add(10 * time.Minute), testNow, testNow}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, state),
			SendChannelCode: func(_ context.Context, _ CrucibleChannel, _ SnapshotData, code string) error {
				sentCode = code
				return nil
			},
		})

		bad := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/crucible/send-code", map[string]any{"channel": "totp"})
		bad.Header.Set(PortalSessionHeaderName, "tok")
		bad.Header.Set(DeviceCredentialHeaderName, "device-1")
		recBad := httptest.NewRecorder()
		h.CrucibleSendCode(recBad, bad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("bad channel status = %d, want 400", recBad.Code)
		}

		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/crucible/send-code", map[string]any{"channel": "primary_email"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleSendCode(rec, req)
		if rec.Code != http.StatusOK || len(sentCode) != 6 {
			t.Fatalf("status = %d, sentCode=%q, body=%s", rec.Code, sentCode, rec.Body.String())
		}
	})

	t.Run("verify_old_password_completes_crucible", func(t *testing.T) {
		var events []recordedEvent
		var resetCalled atomic.Bool
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(true), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "crucible_channels_verified"):
					return &fakeRows{
						cols: []string{"crucible_channels_verified"},
						data: [][]driver.Value{{"{primary_email,totp}"}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
			execFn: func(q string, args []driver.NamedValue) (driver.Result, error) {
				if strings.Contains(q, "DELETE FROM account_recovery_attempt_budgets") && len(args) == 3 && args[2].Value == string(BudgetScopeCrucible) {
					resetCalled.Store(true)
				}
				return fakeResult{affected: 1}, nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
			EmitEvent: func(reason, outcome, severity, route, ref string) {
				events = append(events, recordedEvent{reason, outcome, severity, route, ref})
			},
		})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/crucible/verify", map[string]any{
			"channel": "old_password", "old_password": "pw",
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		m := decodeMap(t, rec)
		if passed, ok := m["crucible_passed"].(bool); !ok || !passed {
			t.Fatalf("expected crucible_passed=true, got %+v", m)
		}
		if !resetCalled.Load() {
			t.Fatal("expected BudgetScopeCrucible reset when crucible passes")
		}
		if len(events) != 1 || events[0].reason != string(securityevent.ReasonRecoveryCrucibleVerified) {
			t.Fatalf("events = %+v", events)
		}
	})

	t.Run("verify_budget_locked", func(t *testing.T) {
		var dummyCalls atomic.Int32
		var pwChecked atomic.Bool
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(false), nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:      newFakeDB(t, state),
			HMACKey: testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool {
				pwChecked.Store(true)
				return true
			},
			DummyArgon2Work: func() { dummyCalls.Add(1) },
		})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/crucible/verify", map[string]any{
			"channel": "old_password", "old_password": "pw",
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
		}
		assertNoStore(t, rec)
		m := decodeMap(t, rec)
		if code, ok := m["error_code"].(string); !ok || code != errCodeCrucibleFailed {
			t.Fatalf("error_code = %+v, want %s", m["error_code"], errCodeCrucibleFailed)
		}
		if dummyCalls.Load() != 1 {
			t.Fatalf("DummyArgon2Work calls = %d, want 1", dummyCalls.Load())
		}
		if pwChecked.Load() {
			t.Fatal("credential verification must not run when BudgetScopeCrucible is locked")
		}
	})
}

func TestPortalHandler_DeviceBindingEnforced(t *testing.T) {
	state := &fakeDBState{
		queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(q, "FROM recovery_portal_sessions") {
				return testPortalSessionRows(testNow, testNow), nil
			}
			return &fakeRows{}, nil
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state), HMACKey: testHMACKey()})

	endpoints := []struct {
		name string
		fn   http.HandlerFunc
		req  func() *http.Request
	}{
		{"crucible_send_code", h.CrucibleSendCode, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email"})
		}},
		{"crucible_verify", h.CrucibleVerify, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "old_password", "old_password": "pw"})
		}},
		{"remediation_summary", h.RemediationSummary, func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "/x", nil)
		}},
		{"remediation_email", h.RemediationEmail, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore_primary": true})
		}},
		{"remediation_phone", h.RemediationPhone, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore": true})
		}},
		{"remediation_password", h.RemediationPassword, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"new_password": "new"})
		}},
		{"remediation_mfa", h.RemediationMFA, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"action": "add"})
		}},
		{"remediation_ioc", h.RemediationIOC, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"kind": "session", "value": "s1"})
		}},
		{"complete_recovery", h.CompleteRecovery, func() *http.Request {
			return newJSONReq(t, http.MethodPost, "/x", map[string]any{"affirm_reviewed_items": true, "affirm_sessions_reviewed": true})
		}},
	}

	for _, ep := range endpoints {
		for _, tc := range []struct {
			label  string
			devTok string
		}{
			{"missing", ""},
			{"mismatch", "wrong-device"},
		} {
			t.Run(ep.name+"_"+tc.label, func(t *testing.T) {
				req := ep.req()
				req.Header.Set(PortalSessionHeaderName, "tok")
				if tc.devTok != "" {
					req.Header.Set(DeviceCredentialHeaderName, tc.devTok)
				}
				rec := httptest.NewRecorder()
				ep.fn(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403; body=%s", rec.Code, rec.Body.String())
				}
				assertNoStore(t, rec)
				m := decodeMap(t, rec)
				if code, ok := m["error_code"].(string); !ok || code != errCodeDeviceReverifyRequired {
					t.Fatalf("error_code = %+v, want %s", m["error_code"], errCodeDeviceReverifyRequired)
				}
				if msg, ok := m["error"].(string); !ok || msg != errMsgDeviceReverifyRequired {
					t.Fatalf("error = %+v, want %q", m["error"], errMsgDeviceReverifyRequired)
				}
			})
		}
	}
}

func TestPortalHandler_Remediation_TOCTOU_NotInRecovery(t *testing.T) {
	var mutated atomic.Bool
	state := &fakeDBState{
		queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "FROM recovery_portal_sessions"):
				return testPortalSessionRows(testNow, nil), nil
			case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
				return testInRecoveryExistsRow(false), nil
			default:
				return &fakeRows{}, nil
			}
		},
		execFn: func(string, []driver.NamedValue) (driver.Result, error) {
			mutated.Store(true)
			return fakeResult{affected: 1}, nil
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{
		DB:      newFakeDB(t, state),
		HMACKey: testHMACKey(),
		RemediateEmail: func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error {
			mutated.Store(true)
			return nil
		},
		RemediatePhone: func(context.Context, *sql.Tx, string, SnapshotData, bool) error {
			mutated.Store(true)
			return nil
		},
		RemediatePassword: func(context.Context, *sql.Tx, RemediatePasswordInput) (string, error) {
			mutated.Store(true)
			return "00000000000000000000000000000003", nil
		},
		RemediateMFA: func(context.Context, *sql.Tx, string, RemediateMFAInput) error {
			mutated.Store(true)
			return nil
		},
	})

	cases := []struct {
		name string
		fn   http.HandlerFunc
		body map[string]any
	}{
		{"email", h.RemediationEmail, map[string]any{"restore_primary": true}},
		{"phone", h.RemediationPhone, map[string]any{"restore": true}},
		{"password", h.RemediationPassword, map[string]any{"new_password": "StrongNewPass!123"}},
		{"mfa", h.RemediationMFA, map[string]any{"action": "add", "method": "totp"}},
		{"ioc", h.RemediationIOC, map[string]any{"kind": "session", "value": "s1"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := newJSONReq(t, http.MethodPost, "/x", tc.body)
			req.Header.Set(PortalSessionHeaderName, "tok")
			req.Header.Set(DeviceCredentialHeaderName, "device-1")
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
			}
			assertNoStore(t, rec)
			if mutated.Load() {
				t.Fatal("mutation must not run when account is no longer in_recovery")
			}
		})
	}
}

func TestPortalHandler_RemediationPassword_8KiBCap(t *testing.T) {
	state := &fakeDBState{
		queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "FROM recovery_portal_sessions"):
				return testPortalSessionRows(testNow, nil), nil
			case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
				return testInRecoveryExistsRow(true), nil
			default:
				return &fakeRows{}, nil
			}
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{
		DB: newFakeDB(t, state),
		RemediatePassword: func(_ context.Context, _ *sql.Tx, _ RemediatePasswordInput) (string, error) {
			return "00000000000000000000000000000003", nil
		},
	})

	// >4 KiB but <8 KiB wrapped key succeeds.
	wrapped := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 4200))
	req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/remediation/password", map[string]any{
		"new_password":        "StrongNewPass!123",
		"wrapped_private_key": wrapped,
		"key_derivation_alg":  "argon2id",
	})
	req.Header.Set(PortalSessionHeaderName, "tok")
	req.Header.Set(DeviceCredentialHeaderName, "device-1")
	rec := httptest.NewRecorder()
	h.RemediationPassword(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("5.6KiB password payload status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// >8 KiB rejected.
	huge := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 7000))
	reqHuge := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/remediation/password", map[string]any{
		"new_password":        "StrongNewPass!123",
		"wrapped_private_key": huge,
	})
	reqHuge.Header.Set(PortalSessionHeaderName, "tok")
	reqHuge.Header.Set(DeviceCredentialHeaderName, "device-1")
	recHuge := httptest.NewRecorder()
	h.RemediationPassword(recHuge, reqHuge)
	if recHuge.Code != http.StatusBadRequest {
		t.Fatalf(">8KiB password payload status = %d, want 400", recHuge.Code)
	}
}

func TestPortalHandler_RemediationIOC_EmitsEvidenceRef(t *testing.T) {
	var events []recordedEvent
	state := &fakeDBState{
		queryFn: func(q string, args []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "FROM recovery_portal_sessions"):
				return testPortalSessionRows(testNow, nil), nil
			case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
				return testInRecoveryExistsRow(true), nil
			case strings.Contains(q, "INSERT INTO account_recovery_iocs"):
				evRef := args[2].Value
				return &fakeRows{
					cols: []string{"id", "evidence_ref", "observed_at", "reported_at", "expires_at"},
					data: [][]driver.Value{{"ioc-1", evRef, testNow, testNow, testNow.Add(IOCRetention)}},
				}, nil
			default:
				return &fakeRows{}, nil
			}
		},
	}
	h := NewPortalHandler(PortalHandlerDeps{
		DB:      newFakeDB(t, state),
		HMACKey: testHMACKey(),
		EmitEvent: func(reason, outcome, severity, route, ref string) {
			events = append(events, recordedEvent{reason, outcome, severity, route, ref})
		},
	})

	req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/remediation/ioc", map[string]any{
		"kind":     "email_change",
		"value":    "attacker@example.com",
		"metadata": map[string]any{"ip_prefix": "203.0.113.0/24", "dropped_pii": "should-not-appear"},
	})
	req.Header.Set(PortalSessionHeaderName, "tok")
	req.Header.Set(DeviceCredentialHeaderName, "device-1")
	rec := httptest.NewRecorder()
	h.RemediationIOC(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	evRef, ok := m["evidence_ref"].(string)
	if !ok || len(evRef) != 36 {
		t.Fatalf("evidence_ref = %+v, want UUID", m["evidence_ref"])
	}
	if len(events) != 1 || events[0].reason != string(securityevent.ReasonRecoveryIOCRecorded) || events[0].evidenceRef != evRef {
		t.Fatalf("events = %+v, want %s with %s", events, securityevent.ReasonRecoveryIOCRecorded, evRef)
	}
}

func TestPortalHandler_CompleteRecoveryAndLogout(t *testing.T) {
	t.Run("complete_requires_password_remediation", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(_ string, _ []driver.NamedValue) (driver.Rows, error) {
				return testPortalSessionRows(testNow, nil), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/complete", map[string]any{
			"affirm_reviewed_items": true, "affirm_sessions_reviewed": true,
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CompleteRecovery(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
	})

	t.Run("complete_success", func(t *testing.T) {
		var cleared bool
		var events []recordedEvent
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(testNow, testNow), nil
				case strings.Contains(q, "UPDATE account_recovery_states"):
					return &fakeRows{
						cols: []string{"post_recovery_until"},
						data: [][]driver.Value{{testNow.Add(PostRecoveryCooldownDuration)}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                    newFakeDB(t, state),
			PostCommitClearMarker: func(context.Context, string) { cleared = true },
			EmitEvent: func(reason, outcome, severity, route, ref string) {
				events = append(events, recordedEvent{reason, outcome, severity, route, ref})
			},
		})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/complete", map[string]any{
			"affirm_reviewed_items": true, "affirm_sessions_reviewed": true,
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CompleteRecovery(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if !cleared {
			t.Fatal("expected PostCommitClearMarker to be called")
		}
		var sawClearedCookie bool
		for _, c := range rec.Result().Cookies() {
			if c.Name == PortalSessionCookieName && c.MaxAge < 0 {
				sawClearedCookie = true
			}
		}
		if !sawClearedCookie {
			t.Fatal("expected portal cookie to be cleared")
		}
		if len(events) != 2 || events[0].reason != string(securityevent.ReasonRecoveryRemediationCompleted) || events[1].reason != string(securityevent.ReasonRecoveryPortalSessionRevoked) {
			t.Fatalf("events = %+v", events)
		}
	})

	t.Run("logout_success", func(t *testing.T) {
		var events []recordedEvent
		state := &fakeDBState{
			queryFn: func(_ string, _ []driver.NamedValue) (driver.Rows, error) {
				return testPortalSessionRows(testNow, nil), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, state),
			EmitEvent: func(reason, outcome, severity, route, ref string) {
				events = append(events, recordedEvent{reason, outcome, severity, route, ref})
			},
		})
		req := newJSONReq(t, http.MethodPost, "/api/v1/auth/recovery/portal/logout", map[string]any{})
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.PortalLogout(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if len(events) != 1 || events[0].reason != string(securityevent.ReasonRecoveryPortalSessionRevoked) {
			t.Fatalf("events = %+v", events)
		}
	})
}

func TestPortalHandler_VerifySSOReauthInputPassthrough(t *testing.T) {
	want := VerifySSOReauthInput{
		Provider:     "google",
		State:        "state-expected",
		IDToken:      "id-token-123",
		Nonce:        "nonce-abc",
		CodeVerifier: "verifier-789",
	}

	ssoFields := func(base map[string]any) map[string]any {
		base["sso_provider"] = want.Provider
		base["sso_state"] = want.State
		base["sso_id_token"] = want.IDToken
		base["sso_nonce"] = want.Nonce
		base["sso_code_verifier"] = want.CodeVerifier
		return base
	}

	newState := func() *fakeDBState {
		return &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(true), nil
				case strings.Contains(q, "SELECT id FROM account_recovery_snapshots"):
					return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"snap-1"}}}, nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "SELECT id FROM users"):
					return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"user-1"}}}, nil
				case strings.Contains(q, "SELECT state FROM account_recovery_states"):
					return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
				case strings.Contains(q, "INSERT INTO recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "crucible_channels_verified"):
					return &fakeRows{
						cols: []string{"crucible_channels_verified"},
						data: [][]driver.Value{{"{primary_email,totp}"}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
	}

	cases := []struct {
		name string
		path string
		body map[string]any
		call func(h *PortalHandler, w http.ResponseWriter, r *http.Request)
	}{
		{
			name: "containment_confirm",
			path: "/api/v1/auth/recovery/portal/containment/confirm",
			body: ssoFields(map[string]any{"email": "alice@example.com", "mfa_method": "totp", "mfa_code": "123456"}),
			call: func(h *PortalHandler, w http.ResponseWriter, r *http.Request) { h.ContainmentConfirm(w, r) },
		},
		{
			name: "crucible_reverify",
			path: "/api/v1/auth/recovery/portal/crucible/reverify",
			body: ssoFields(map[string]any{"mfa_method": "totp", "mfa_code": "123456"}),
			call: func(h *PortalHandler, w http.ResponseWriter, r *http.Request) { h.CrucibleReverify(w, r) },
		},
		{
			name: "crucible_verify",
			path: "/api/v1/auth/recovery/portal/crucible/verify",
			body: ssoFields(map[string]any{"channel": "old_password"}),
			call: func(h *PortalHandler, w http.ResponseWriter, r *http.Request) { h.CrucibleVerify(w, r) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got VerifySSOReauthInput
			var called bool
			h := NewPortalHandler(PortalHandlerDeps{
				DB:      newFakeDB(t, newState()),
				HMACKey: testHMACKey(),
				VerifySSOReauth: func(_ context.Context, _ SnapshotData, in VerifySSOReauthInput) (bool, error) {
					called = true
					got = in
					return true, nil
				},
				VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
					return true, nil
				},
				RotateEpochAndRevoke: func(context.Context, *sql.Tx, string) (string, error) {
					return "00000000000000000000000000000002", nil
				},
				SecureCookies: true,
			})
			req := newJSONReq(t, http.MethodPost, tc.path, tc.body)
			req.Header.Set(PortalSessionHeaderName, "tok")
			req.Header.Set(DeviceCredentialHeaderName, "device-1")
			rec := httptest.NewRecorder()
			tc.call(h, rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if !called {
				t.Fatal("expected VerifySSOReauth to be called")
			}
			if got != want {
				t.Fatalf("VerifySSOReauth input = %+v, want %+v", got, want)
			}
		})
	}
}

// --- Additional coverage tests for SonarCloud/coverage gate ---

func testSnapshotRowsWithOptions(mutate func(row []driver.Value)) *fakeRows {
	rows := testSnapshotRows()
	if mutate != nil {
		mutate(rows.data[0])
	}
	return rows
}

func testErrBoom() error {
	return errors.New("boom")
}

func TestClientIP(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{name: "ipv4 with port", remoteAddr: "203.0.113.10:8080", want: "203.0.113.10"},
		{name: "ipv4 without port", remoteAddr: "203.0.113.10", want: "203.0.113.10"},
		{name: "ipv6 with port", remoteAddr: "[2001:db8::1]:443", want: "2001:db8::1"},
		{name: "ipv6 without port", remoteAddr: "2001:db8::1", want: "2001:db8::1"},
		{name: "ipv6 with whitespace", remoteAddr: "  [2001:db8::2]:8443  ", want: "2001:db8::2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if got := clientIP(req); got != tc.want {
				t.Fatalf("clientIP(%q) = %q, want %q", tc.remoteAddr, got, tc.want)
			}
		})
	}
}

func TestPortalHandler_SecureCookieAlwaysTrue(t *testing.T) {
	h := NewPortalHandler(PortalHandlerDeps{SecureCookies: false})
	rec := httptest.NewRecorder()
	h.setCookieWithPath(rec, "test_cookie", "val", "/path", http.SameSiteStrictMode, 60)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies count = %d, want 1", len(cookies))
	}
	if !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("cookie = %+v, want Secure=true and HttpOnly=true", cookies[0])
	}
}

func TestPortalHandler_ContainmentDescriptor_EdgeCases(t *testing.T) {
	t.Run("missing_email", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, &fakeDBState{}),
			DescriptorLookup: func(context.Context, string, *SnapshotRow) (any, error) {
				return map[string]any{"ok": true}, nil
			},
		})
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{"email": "   "}))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("nil_deps_503", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{})
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{"email": "a@b.com"}))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("snapshot_query_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, testErrBoom()
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, state),
			DescriptorLookup: func(context.Context, string, *SnapshotRow) (any, error) {
				return map[string]any{"ok": true}, nil
			},
		})
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{"email": "a@b.com"}))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("lookup_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return testSnapshotRows(), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, state),
			DescriptorLookup: func(context.Context, string, *SnapshotRow) (any, error) {
				return nil, testErrBoom()
			},
		})
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{"email": "alice@example.com"}))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("real_descriptor_found", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return testSnapshotRows(), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, state),
			DescriptorLookup: func(_ context.Context, _ string, snap *SnapshotRow) (any, error) {
				return map[string]any{"realm": "real", "matched": snap != nil}, nil
			},
		})
		rec := httptest.NewRecorder()
		h.ContainmentDescriptor(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{"email": "alice@example.com"}))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		m := decodeMap(t, rec)
		desc, ok := m["descriptor"].(map[string]any)
		if !ok {
			t.Fatalf("expected descriptor map, got %+v", m)
		}
		if matched, ok := desc["matched"].(bool); !ok || !matched {
			t.Fatalf("expected matched=true, got %+v", desc)
		}
	})
}

func TestPortalHandler_ContainmentConfirm_EdgeCases(t *testing.T) {
	t.Run("invalid_json", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{}), HMACKey: testHMACKey()})
		req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{bad"))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ContainmentConfirm(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("missing_hmac_or_db_503", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{})})
		rec := httptest.NewRecorder()
		h.ContainmentConfirm(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{"email": "alice@example.com"}))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("nil_mfa_verifier_401", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "account_recovery_attempt_budgets") {
					return testBudgetRow(true), nil
				}
				return testSnapshotRows(), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
		})
		rec := httptest.NewRecorder()
		h.ContainmentConfirm(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{
			"email": "alice@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456",
		}))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("no_channel_409", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "account_recovery_attempt_budgets") {
					return testBudgetRow(true), nil
				}
				return testSnapshotRowsWithOptions(func(row []driver.Value) {
					row[4] = "" // clear old_primary_email
					row[6] = "" // clear old_primary_email_norm
				}), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
			VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
				return true, nil
			},
		})
		rec := httptest.NewRecorder()
		h.ContainmentConfirm(rec, newJSONReq(t, http.MethodPost, "/x", map[string]any{
			"email": "alice@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456",
		}))
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("rotate_epoch_error_401", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "account_recovery_attempt_budgets") {
					return testBudgetRow(true), nil
				}
				return testSnapshotRows(), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
			VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
				return true, nil
			},
			RotateEpochAndRevoke: func(context.Context, *sql.Tx, string) (string, error) {
				return "", testErrBoom()
			},
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{
			"email": "alice@example.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456",
		})
		req.RemoteAddr = "203.0.113.10" // also covers clientIP without port
		req.Header.Set(DeviceCredentialHeaderName, "existing-dev")
		rec := httptest.NewRecorder()
		h.ContainmentConfirm(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})
}

func TestPortalHandler_AuthenticatePortal_AndStatusErrors(t *testing.T) {
	t.Run("nil_db_503", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{})
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("invalid_session_401", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{}, nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set(PortalSessionHeaderName, "bad")
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("session_db_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, testErrBoom()
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("status_query_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM recovery_portal_sessions") {
					return testPortalSessionRows(testNow, nil), nil
				}
				return nil, testErrBoom()
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("status_with_post_recovery_until", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM recovery_portal_sessions") {
					return testPortalSessionRows(testNow, testNow), nil
				}
				return &fakeRows{
					cols: []string{"state", "crucible_stage", "crucible_required_channels", "crucible_channels_verified", "post_recovery_until"},
					data: [][]driver.Value{{"post_recovery", "channels_verified", "{primary_email}", "{primary_email}", testNow.Add(24 * time.Hour)}},
				}, nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.PortalStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		m := decodeMap(t, rec)
		if _, ok := m["post_recovery_until"].(string); !ok {
			t.Fatalf("expected post_recovery_until, got %+v", m)
		}
	})
}

func TestPortalHandler_CrucibleReverify_EdgeCases(t *testing.T) {
	baseQuery := func(q string, _ []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM recovery_portal_sessions"):
			return testPortalSessionRows(nil, nil), nil
		case strings.Contains(q, "account_recovery_attempt_budgets"):
			return testBudgetRow(true), nil
		case strings.Contains(q, "FROM account_recovery_snapshots"):
			return testSnapshotRows(), nil
		default:
			return &fakeRows{}, nil
		}
	}

	t.Run("missing_hmac_503", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: baseQuery})})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"mfa_method": "totp", "mfa_code": "123456"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("missing_fields_401", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: baseQuery}), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{})
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("credential_fail_401", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, &fakeDBState{queryFn: baseQuery}),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return false },
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"old_password": "bad", "mfa_method": "totp", "mfa_code": "123456"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "dev-2")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("nil_mfa_verifier_401", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, &fakeDBState{queryFn: baseQuery}),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"old_password": "pw", "mfa_method": "totp", "mfa_code": "123456"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "dev-2")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("update_exec_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: baseQuery,
			execFn:  func(string, []driver.NamedValue) (driver.Result, error) { return nil, testErrBoom() },
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:                newFakeDB(t, state),
			HMACKey:           testHMACKey(),
			VerifyOldPassword: func(context.Context, SnapshotData, string) bool { return true },
			VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
				return true, nil
			},
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"old_password": "pw", "mfa_method": "totp", "mfa_code": "123456"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "dev-2")
		rec := httptest.NewRecorder()
		h.CrucibleReverify(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})
}

func TestPortalHandler_CrucibleSendCode_EdgeCases(t *testing.T) {
	t.Run("nil_sender_503", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return testPortalSessionRows(nil, nil), nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleSendCode(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("cooldown_429", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "FROM account_recovery_crucible_challenges"):
					return &fakeRows{
						cols: []string{"id", "user_id", "portal_session_id", "snapshot_id", "channel", "destination_digest", "send_count", "failed_attempts", "verified_at", "consumed_at", "expires_at", "created_at", "updated_at", "expired", "cooldown_active"},
						data: [][]driver.Value{{"ch-1", "user-1", "ps-1", "snap-1", "primary_email", nil, int64(1), int64(0), nil, nil, testNow.Add(10 * time.Minute), testNow, testNow, false, true}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:              newFakeDB(t, state),
			SendChannelCode: func(context.Context, CrucibleChannel, SnapshotData, string) error { return nil },
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleSendCode(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("send_error_503", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "INSERT INTO account_recovery_crucible_challenges"):
					return &fakeRows{
						cols: []string{"id", "user_id", "portal_session_id", "snapshot_id", "channel", "destination_digest", "send_count", "failed_attempts", "verified_at", "consumed_at", "expires_at", "created_at", "updated_at"},
						data: [][]driver.Value{{"ch-1", "user-1", "ps-1", "snap-1", "primary_email", nil, int64(1), int64(0), nil, nil, testNow.Add(10 * time.Minute), testNow, testNow}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:              newFakeDB(t, state),
			SendChannelCode: func(context.Context, CrucibleChannel, SnapshotData, string) error { return testErrBoom() },
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleSendCode(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("snapshot_missing_409", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM recovery_portal_sessions") {
					return testPortalSessionRows(nil, nil), nil
				}
				return &fakeRows{}, nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:              newFakeDB(t, state),
			SendChannelCode: func(context.Context, CrucibleChannel, SnapshotData, string) error { return nil },
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleSendCode(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
	})
}

func TestPortalHandler_CrucibleVerify_Factors(t *testing.T) {
	codeHash := sha256.Sum256([]byte("654321"))

	makeState := func(failedAttempts int, verifiedChannels string) *fakeDBState {
		return &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(true), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRows(), nil
				case strings.Contains(q, "FROM account_recovery_crucible_challenges"):
					return &fakeRows{
						cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
						data: [][]driver.Value{{"ch-1", codeHash[:], int64(failedAttempts), nil, false}},
					}, nil
				case strings.Contains(q, "crucible_channels_verified"):
					return &fakeRows{
						cols: []string{"crucible_channels_verified"},
						data: [][]driver.Value{{verifiedChannels}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
	}

	t.Run("invalid_channel_400", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, makeState(0, "{}")), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "invalid_ch"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("missing_hmac_503", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, makeState(0, "{}"))})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email", "code": "654321"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("otp_success", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, makeState(0, "{primary_email}")), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email", "code": "654321"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("otp_wrong_code_401", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, makeState(0, "{}")), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email", "code": "000000"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("otp_exhausted_429", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, makeState(MaxChallengeFailedAttempts-1, "{}")), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "primary_email", "code": "000000"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("mfa_factor_nil_and_success", func(t *testing.T) {
		hNil := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, makeState(0, "{}")), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "totp", "code": "123456"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		recNil := httptest.NewRecorder()
		hNil.CrucibleVerify(recNil, req)
		if recNil.Code != http.StatusUnauthorized {
			t.Fatalf("nil MFA verifier status = %d, want 401", recNil.Code)
		}

		hOK := NewPortalHandler(PortalHandlerDeps{
			DB:      newFakeDB(t, makeState(0, "{totp}")),
			HMACKey: testHMACKey(),
			VerifyPreChangeMFA: func(context.Context, *sql.Tx, SnapshotRow, string, string) (bool, error) {
				return true, nil
			},
		})
		req2 := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "totp", "code": "123456"})
		req2.Header.Set(PortalSessionHeaderName, "tok")
		req2.Header.Set(DeviceCredentialHeaderName, "device-1")
		recOK := httptest.NewRecorder()
		hOK.CrucibleVerify(recOK, req2)
		if recOK.Code != http.StatusOK {
			t.Fatalf("MFA success status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
		}
	})
}

func TestPortalHandler_RemediationSummary_AndAdapters(t *testing.T) {
	inRecoveryQuery := func(q string, _ []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM recovery_portal_sessions"):
			return testPortalSessionRows(testNow, nil), nil
		case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
			return testInRecoveryExistsRow(true), nil
		case strings.Contains(q, "FROM account_recovery_snapshots"):
			return testSnapshotRows(), nil
		default:
			return &fakeRows{}, nil
		}
	}

	t.Run("summary_db_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM recovery_portal_sessions") {
					return testPortalSessionRows(testNow, nil), nil
				}
				return nil, testErrBoom()
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.RemediationSummary(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("summary_success", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(testNow, nil), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return &fakeRows{
						cols: []string{"id", "old_primary_email", "new_primary_email", "backup_emails_snapshot", "mfa_methods_snapshot", "has_phone", "has_old_key", "old_key_derivation_salt", "old_key_derivation_alg", "old_public_key"},
						data: [][]driver.Value{{"snap-1", "alice@example.com", "evil@example.com", []byte("[]"), "{totp}", false, false, nil, nil, nil}},
					}, nil
				case strings.Contains(q, "FROM users"):
					return &fakeRows{
						cols: []string{"mfa_methods"},
						data: [][]driver.Value{{"{totp}"}},
					}, nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.RemediationSummary(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("email_nil_adapter_and_success", func(t *testing.T) {
		hNil := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery})})
		reqNil := newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore_primary": true})
		reqNil.Header.Set(PortalSessionHeaderName, "tok")
		reqNil.Header.Set(DeviceCredentialHeaderName, "device-1")
		recNil := httptest.NewRecorder()
		hNil.RemediationEmail(recNil, reqNil)
		if recNil.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil email adapter status = %d, want 503", recNil.Code)
		}

		hOK := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}),
			RemediateEmail: func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error {
				return nil
			},
		})
		reqOK := newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore_primary": true, "restore_backup": true})
		reqOK.Header.Set(PortalSessionHeaderName, "tok")
		reqOK.Header.Set(DeviceCredentialHeaderName, "device-1")
		recOK := httptest.NewRecorder()
		hOK.RemediationEmail(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("email success status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
		}
	})

	t.Run("phone_nil_adapter_and_success", func(t *testing.T) {
		hNil := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery})})
		reqNil := newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore": true})
		reqNil.Header.Set(PortalSessionHeaderName, "tok")
		reqNil.Header.Set(DeviceCredentialHeaderName, "device-1")
		recNil := httptest.NewRecorder()
		hNil.RemediationPhone(recNil, reqNil)
		if recNil.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil phone adapter status = %d, want 503", recNil.Code)
		}

		hOK := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}),
			RemediatePhone: func(context.Context, *sql.Tx, string, SnapshotData, bool) error {
				return nil
			},
		})
		reqOK := newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore": true})
		reqOK.Header.Set(PortalSessionHeaderName, "tok")
		reqOK.Header.Set(DeviceCredentialHeaderName, "device-1")
		recOK := httptest.NewRecorder()
		hOK.RemediationPhone(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("phone success status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
		}
	})

	t.Run("password_edges_and_reset_e2ee", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}),
			RemediatePassword: func(context.Context, *sql.Tx, RemediatePasswordInput) (string, error) {
				return "00000000000000000000000000000003", nil
			},
		})

		// Empty password -> 400
		reqEmpty := newJSONReq(t, http.MethodPost, "/x", map[string]any{"new_password": "   "})
		reqEmpty.Header.Set(PortalSessionHeaderName, "tok")
		reqEmpty.Header.Set(DeviceCredentialHeaderName, "device-1")
		recEmpty := httptest.NewRecorder()
		h.RemediationPassword(recEmpty, reqEmpty)
		if recEmpty.Code != http.StatusBadRequest {
			t.Fatalf("empty password status = %d, want 400", recEmpty.Code)
		}

		// Bad base64 -> 400
		for _, field := range []string{"wrapped_private_key", "key_derivation_salt", "public_key"} {
			reqBad := newJSONReq(t, http.MethodPost, "/x", map[string]any{"new_password": "pw", field: "!!!not-b64!!!"})
			reqBad.Header.Set(PortalSessionHeaderName, "tok")
			reqBad.Header.Set(DeviceCredentialHeaderName, "device-1")
			recBad := httptest.NewRecorder()
			h.RemediationPassword(recBad, reqBad)
			if recBad.Code != http.StatusBadRequest {
				t.Fatalf("bad %s status = %d, want 400", field, recBad.Code)
			}
		}

		// reset_e2ee: true -> 200
		reqReset := newJSONReq(t, http.MethodPost, "/x", map[string]any{"new_password": "StrongNewPass!123", "reset_e2ee": true})
		reqReset.Header.Set(PortalSessionHeaderName, "tok")
		reqReset.Header.Set(DeviceCredentialHeaderName, "device-1")
		recReset := httptest.NewRecorder()
		h.RemediationPassword(recReset, reqReset)
		if recReset.Code != http.StatusOK {
			t.Fatalf("reset_e2ee status = %d, want 200; body=%s", recReset.Code, recReset.Body.String())
		}

		// Nil adapter -> 503
		hNil := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery})})
		reqNil := newJSONReq(t, http.MethodPost, "/x", map[string]any{"new_password": "StrongNewPass!123"})
		reqNil.Header.Set(PortalSessionHeaderName, "tok")
		reqNil.Header.Set(DeviceCredentialHeaderName, "device-1")
		recNil := httptest.NewRecorder()
		hNil.RemediationPassword(recNil, reqNil)
		if recNil.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil password adapter status = %d, want 503", recNil.Code)
		}
	})

	t.Run("mfa_actions_and_nil_adapter", func(t *testing.T) {
		hNil := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery})})
		reqNil := newJSONReq(t, http.MethodPost, "/x", map[string]any{"action": "add", "method": "totp"})
		reqNil.Header.Set(PortalSessionHeaderName, "tok")
		reqNil.Header.Set(DeviceCredentialHeaderName, "device-1")
		recNil := httptest.NewRecorder()
		hNil.RemediationMFA(recNil, reqNil)
		if recNil.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil MFA adapter status = %d, want 503", recNil.Code)
		}

		hOK := NewPortalHandler(PortalHandlerDeps{
			DB:           newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}),
			RemediateMFA: func(context.Context, *sql.Tx, string, RemediateMFAInput) error { return nil },
		})
		for _, tc := range []struct {
			action string
			want   int
		}{
			{"add", http.StatusOK},
			{"update", http.StatusOK},
			{"remove", http.StatusOK},
			{"bogus", http.StatusBadRequest},
		} {
			req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"action": tc.action, "method": "totp"})
			req.Header.Set(PortalSessionHeaderName, "tok")
			req.Header.Set(DeviceCredentialHeaderName, "device-1")
			rec := httptest.NewRecorder()
			hOK.RemediationMFA(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("mfa action %q status = %d, want %d", tc.action, rec.Code, tc.want)
			}
		}
	})

	t.Run("ioc_edge_cases", func(t *testing.T) {
		hNoKey := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery})})
		reqNoKey := newJSONReq(t, http.MethodPost, "/x", map[string]any{"kind": "email_change", "value": "v"})
		reqNoKey.Header.Set(PortalSessionHeaderName, "tok")
		reqNoKey.Header.Set(DeviceCredentialHeaderName, "device-1")
		recNoKey := httptest.NewRecorder()
		hNoKey.RemediationIOC(recNoKey, reqNoKey)
		if recNoKey.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil HMACKey IOC status = %d, want 503", recNoKey.Code)
		}

		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}), HMACKey: testHMACKey()})
		reqBadKind := newJSONReq(t, http.MethodPost, "/x", map[string]any{"kind": "not_a_kind", "value": "v"})
		reqBadKind.Header.Set(PortalSessionHeaderName, "tok")
		reqBadKind.Header.Set(DeviceCredentialHeaderName, "device-1")
		recBadKind := httptest.NewRecorder()
		h.RemediationIOC(recBadKind, reqBadKind)
		if recBadKind.Code != http.StatusBadRequest {
			t.Fatalf("bad kind status = %d, want 400", recBadKind.Code)
		}

		reqBadTime := newJSONReq(t, http.MethodPost, "/x", map[string]any{"kind": "email_change", "value": "v", "observed_at": "not-rfc3339"})
		reqBadTime.Header.Set(PortalSessionHeaderName, "tok")
		reqBadTime.Header.Set(DeviceCredentialHeaderName, "device-1")
		recBadTime := httptest.NewRecorder()
		h.RemediationIOC(recBadTime, reqBadTime)
		if recBadTime.Code != http.StatusBadRequest {
			t.Fatalf("bad observed_at status = %d, want 400", recBadTime.Code)
		}
	})
}

func TestPortalHandler_CompleteAndLogout_Errors(t *testing.T) {
	t.Run("complete_db_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM recovery_portal_sessions") {
					return testPortalSessionRows(testNow, testNow), nil
				}
				return nil, testErrBoom()
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"affirm_reviewed_items": true, "affirm_sessions_reviewed": true})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CompleteRecovery(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("logout_exec_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return testPortalSessionRows(testNow, nil), nil
			},
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return nil, testErrBoom()
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state)})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{})
		req.Header.Set(PortalSessionHeaderName, "tok")
		rec := httptest.NewRecorder()
		h.PortalLogout(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})
}

func TestPortalHandler_AdapterAndLockErrors(t *testing.T) {
	inRecoveryQuery := func(q string, _ []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM recovery_portal_sessions"):
			return testPortalSessionRows(testNow, nil), nil
		case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
			return testInRecoveryExistsRow(true), nil
		case strings.Contains(q, "FROM account_recovery_snapshots"):
			return testSnapshotRows(), nil
		default:
			return &fakeRows{}, nil
		}
	}

	t.Run("invalid_json_on_endpoints", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}), HMACKey: testHMACKey()})
		handlers := []struct {
			name string
			fn   http.HandlerFunc
		}{
			{"crucible_reverify", h.CrucibleReverify},
			{"crucible_send", h.CrucibleSendCode},
			{"crucible_verify", h.CrucibleVerify},
			{"remediation_email", h.RemediationEmail},
			{"remediation_phone", h.RemediationPhone},
			{"remediation_mfa", h.RemediationMFA},
			{"remediation_ioc", h.RemediationIOC},
			{"complete", h.CompleteRecovery},
		}
		for _, tc := range handlers {
			req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{bad"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(PortalSessionHeaderName, "tok")
			req.Header.Set(DeviceCredentialHeaderName, "device-1")
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400", tc.name, rec.Code)
			}
		}
	})

	t.Run("unauthenticated_portal_endpoints", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{}), HMACKey: testHMACKey()})
		for _, tc := range []struct {
			name string
			fn   http.HandlerFunc
			body map[string]any
		}{
			{"crucible_reverify", h.CrucibleReverify, map[string]any{}},
			{"crucible_send", h.CrucibleSendCode, map[string]any{"channel": "primary_email"}},
			{"crucible_verify", h.CrucibleVerify, map[string]any{"channel": "old_password"}},
			{"logout", h.PortalLogout, map[string]any{}},
		} {
			rec := httptest.NewRecorder()
			tc.fn(rec, newJSONReq(t, http.MethodPost, "/x", tc.body))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s status = %d, want 401", tc.name, rec.Code)
			}
		}
	})

	t.Run("adapter_errors_500", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{
			DB:      newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}),
			HMACKey: testHMACKey(),
			RemediateEmail: func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error {
				return testErrBoom()
			},
			RemediatePhone: func(context.Context, *sql.Tx, string, SnapshotData, bool) error {
				return testErrBoom()
			},
			RemediatePassword: func(context.Context, *sql.Tx, RemediatePasswordInput) (string, error) {
				return "", testErrBoom()
			},
			RemediateMFA: func(context.Context, *sql.Tx, string, RemediateMFAInput) error {
				return testErrBoom()
			},
		})
		for _, tc := range []struct {
			name string
			fn   http.HandlerFunc
			body map[string]any
		}{
			{"email", h.RemediationEmail, map[string]any{"restore_primary": true}},
			{"phone", h.RemediationPhone, map[string]any{"restore": true}},
			{"password", h.RemediationPassword, map[string]any{"new_password": "StrongNewPass!123"}},
			{"mfa", h.RemediationMFA, map[string]any{"action": "add", "method": "totp"}},
		} {
			req := newJSONReq(t, http.MethodPost, "/x", tc.body)
			req.Header.Set(PortalSessionHeaderName, "tok")
			req.Header.Set(DeviceCredentialHeaderName, "device-1")
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s status = %d, want 500; body=%s", tc.name, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("ioc_bad_metadata_400", func(t *testing.T) {
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, &fakeDBState{queryFn: inRecoveryQuery}), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{
			"kind":     "email_change",
			"value":    "attacker@example.com",
			"metadata": map[string]any{"ip_prefix": 12345},
		})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.RemediationIOC(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad IOC metadata status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("crucible_verify_no_channel_409", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(nil, nil), nil
				case strings.Contains(q, "account_recovery_attempt_budgets"):
					return testBudgetRow(true), nil
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return testSnapshotRowsWithOptions(func(row []driver.Value) {
						row[4] = ""
						row[6] = ""
					}), nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{DB: newFakeDB(t, state), HMACKey: testHMACKey()})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"channel": "old_password", "old_password": "pw"})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.CrucibleVerify(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("remediation_lock_db_error_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM recovery_portal_sessions") && strings.Contains(q, "FOR UPDATE") {
					return nil, testErrBoom()
				}
				if strings.Contains(q, "FROM recovery_portal_sessions") {
					return testPortalSessionRows(testNow, nil), nil
				}
				return &fakeRows{}, nil
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB:      newFakeDB(t, state),
			HMACKey: testHMACKey(),
			RemediateEmail: func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error {
				return nil
			},
		})
		req := newJSONReq(t, http.MethodPost, "/x", map[string]any{"restore_primary": true})
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		h.RemediationEmail(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("remediation_snapshot_missing_500", func(t *testing.T) {
		state := &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM recovery_portal_sessions"):
					return testPortalSessionRows(testNow, nil), nil
				case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
					return testInRecoveryExistsRow(true), nil
				default:
					return &fakeRows{}, nil
				}
			},
		}
		h := NewPortalHandler(PortalHandlerDeps{
			DB: newFakeDB(t, state),
			RemediateEmail: func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error {
				return nil
			},
			RemediatePhone: func(context.Context, *sql.Tx, string, SnapshotData, bool) error {
				return nil
			},
		})
		for _, tc := range []struct {
			name string
			fn   http.HandlerFunc
			body map[string]any
		}{
			{"email", h.RemediationEmail, map[string]any{"restore_primary": true}},
			{"phone", h.RemediationPhone, map[string]any{"restore": true}},
		} {
			req := newJSONReq(t, http.MethodPost, "/x", tc.body)
			req.Header.Set(PortalSessionHeaderName, "tok")
			req.Header.Set(DeviceCredentialHeaderName, "device-1")
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s status = %d, want 500", tc.name, rec.Code)
			}
		}
	})
}

func TestPortalHandler_BeginTxAndCommitErrors(t *testing.T) {
	failCommitDB := func(t *testing.T, queryFn func(string, []driver.NamedValue) (driver.Rows, error)) *sql.DB {
		t.Helper()
		db := sql.OpenDB(&failCommitConnector{state: &fakeDBState{queryFn: queryFn}})
		t.Cleanup(func() { _ = db.Close() })
		return db
	}

	inRecoveryQuery := func(q string, _ []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM recovery_portal_sessions"):
			return testPortalSessionRows(testNow, testNow), nil
		case strings.Contains(q, "account_recovery_states") && strings.Contains(q, "in_recovery"):
			return testInRecoveryExistsRow(true), nil
		case strings.Contains(q, "FROM account_recovery_snapshots"):
			return testSnapshotRows(), nil
		case strings.Contains(q, "UPDATE account_recovery_states"):
			return &fakeRows{
				cols: []string{"post_recovery_until"},
				data: [][]driver.Value{{testNow.Add(PostRecoveryCooldownDuration)}},
			}, nil
		default:
			return &fakeRows{}, nil
		}
	}

	h := NewPortalHandler(PortalHandlerDeps{
		DB:      failCommitDB(t, inRecoveryQuery),
		HMACKey: testHMACKey(),
		RemediateEmail: func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error {
			return nil
		},
		RemediatePhone: func(context.Context, *sql.Tx, string, SnapshotData, bool) error {
			return nil
		},
		RemediatePassword: func(context.Context, *sql.Tx, RemediatePasswordInput) (string, error) {
			return "00000000000000000000000000000003", nil
		},
		RemediateMFA: func(context.Context, *sql.Tx, string, RemediateMFAInput) error {
			return nil
		},
	})

	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
		body map[string]any
	}{
		{"email", h.RemediationEmail, map[string]any{"restore_primary": true}},
		{"phone", h.RemediationPhone, map[string]any{"restore": true}},
		{"password", h.RemediationPassword, map[string]any{"new_password": "StrongNewPass!123"}},
		{"mfa", h.RemediationMFA, map[string]any{"action": "add", "method": "totp"}},
		{"complete", h.CompleteRecovery, map[string]any{"affirm_reviewed_items": true, "affirm_sessions_reviewed": true}},
		{"logout", h.PortalLogout, map[string]any{}},
	} {
		req := newJSONReq(t, http.MethodPost, "/x", tc.body)
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		tc.fn(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s commit error status = %d, want 500; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

type failCommitConnector struct {
	state *fakeDBState
}

func (c *failCommitConnector) Connect(context.Context) (driver.Conn, error) {
	return &failCommitConn{fakeConn: fakeConn{state: c.state}}, nil
}
func (c *failCommitConnector) Driver() driver.Driver { return nil }

type failCommitConn struct {
	fakeConn
}

func (c *failCommitConn) Begin() (driver.Tx, error) { return failCommitTx{}, nil }
func (c *failCommitConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return failCommitTx{}, nil
}

type failCommitTx struct{}

func (failCommitTx) Commit() error   { return testErrBoom() }
func (failCommitTx) Rollback() error { return nil }

func TestPortalHandler_BeginTxErrors(t *testing.T) {
	state := &fakeDBState{
		queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(q, "FROM recovery_portal_sessions") {
				return testPortalSessionRows(testNow, testNow), nil
			}
			return &fakeRows{}, nil
		},
	}
	db := sql.OpenDB(&failBeginConnector{state: state})
	t.Cleanup(func() { _ = db.Close() })

	h := NewPortalHandler(PortalHandlerDeps{
		DB:      db,
		HMACKey: testHMACKey(),
		DescriptorLookup: func(context.Context, string, *SnapshotRow) (any, error) {
			return map[string]any{}, nil
		},
		SendChannelCode: func(context.Context, CrucibleChannel, SnapshotData, string) error { return nil },
		RemediateEmail:  func(context.Context, *sql.Tx, string, SnapshotData, bool, bool) error { return nil },
		RemediatePhone:  func(context.Context, *sql.Tx, string, SnapshotData, bool) error { return nil },
		RemediatePassword: func(context.Context, *sql.Tx, RemediatePasswordInput) (string, error) {
			return "00000000000000000000000000000003", nil
		},
		RemediateMFA: func(context.Context, *sql.Tx, string, RemediateMFAInput) error { return nil },
	})

	cases := []struct {
		name string
		fn   http.HandlerFunc
		body map[string]any
		want int
	}{
		{"descriptor", h.ContainmentDescriptor, map[string]any{"email": "a@b.com"}, http.StatusInternalServerError},
		{"confirm", h.ContainmentConfirm, map[string]any{"email": "a@b.com", "old_password": "pw", "mfa_method": "totp", "mfa_code": "123456"}, http.StatusUnauthorized},
		{"reverify", h.CrucibleReverify, map[string]any{"old_password": "pw", "mfa_method": "totp", "mfa_code": "123456"}, http.StatusInternalServerError},
		{"send_code", h.CrucibleSendCode, map[string]any{"channel": "primary_email"}, http.StatusInternalServerError},
		{"verify", h.CrucibleVerify, map[string]any{"channel": "old_password", "old_password": "pw"}, http.StatusInternalServerError},
		{"email", h.RemediationEmail, map[string]any{"restore_primary": true}, http.StatusInternalServerError},
		{"phone", h.RemediationPhone, map[string]any{"restore": true}, http.StatusInternalServerError},
		{"password", h.RemediationPassword, map[string]any{"new_password": "StrongNewPass!123"}, http.StatusInternalServerError},
		{"mfa", h.RemediationMFA, map[string]any{"action": "add", "method": "totp"}, http.StatusInternalServerError},
		{"ioc", h.RemediationIOC, map[string]any{"kind": "email_change", "value": "v"}, http.StatusInternalServerError},
		{"complete", h.CompleteRecovery, map[string]any{"affirm_reviewed_items": true, "affirm_sessions_reviewed": true}, http.StatusInternalServerError},
		{"logout", h.PortalLogout, map[string]any{}, http.StatusInternalServerError},
	}

	for _, tc := range cases {
		req := newJSONReq(t, http.MethodPost, "/x", tc.body)
		req.Header.Set(PortalSessionHeaderName, "tok")
		req.Header.Set(DeviceCredentialHeaderName, "device-1")
		rec := httptest.NewRecorder()
		tc.fn(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s BeginTx error status = %d, want %d; body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
}

type failBeginConnector struct {
	state *fakeDBState
}

func (c *failBeginConnector) Connect(context.Context) (driver.Conn, error) {
	return &failBeginConn{fakeConn: fakeConn{state: c.state}}, nil
}
func (c *failBeginConnector) Driver() driver.Driver { return nil }

type failBeginConn struct {
	fakeConn
}

func (c *failBeginConn) Begin() (driver.Tx, error) { return nil, testErrBoom() }
func (c *failBeginConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return nil, testErrBoom()
}
