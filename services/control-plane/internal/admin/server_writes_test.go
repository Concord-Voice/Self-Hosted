package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	testJobID               = "0123456789abcdef0123456789abcdef" // pragma: allowlist secret
	testAuthorizationHandle = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type agentCall struct{ path, body string }

// recordingAgent answers every request with status and body and keeps what
// it was asked.
func recordingAgent(t *testing.T, status int, body string) (string, func() []agentCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []agentCall
	sock := fakeAgent(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, agentCall{r.Method + " " + r.URL.Path, string(b)})
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	return sock, func() []agentCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]agentCall(nil), calls...)
	}
}

func writeEngine(sock string, audit *fakeAudit) *gin.Engine {
	r, _ := writeEngineArea(sock, audit)
	return r
}

// boundEngine is writeEngine with a Begin already issued for the test handle.
func boundEngine(sock string, audit *fakeAudit, action string) *gin.Engine {
	r, area := writeEngineArea(sock, audit)
	area.bind(testAuthorizationHandle, "admin-1", action, map[string]string{})
	return r
}

func writeEngineArea(sock string, audit *fakeAudit) (*gin.Engine, *ServerArea) {
	gin.SetMode(gin.TestMode)
	log := logger.NewWithWriter(&bytes.Buffer{})
	h := &Handler{server: newArea(sock, audit), log: log}
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set(adminIDContextKey, "admin-1"); c.Next() })
	r.POST("/server/actions/:action", h.ServerAction)
	r.POST("/server/stepup", h.ServerStepUpBegin)
	r.GET("/server/jobs", h.server.ServerJobs)
	r.GET("/server/jobs/:id", h.server.ServerJob)
	return r, h.server
}

func send(r *gin.Engine, target, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, target, strings.NewReader(body)))
	return rec
}

func TestServerWriteAuthorizationBindsAllActionsToAgentProof(t *testing.T) {
	job := `{"id":"` + testJobID + `","action":"start","state":"running"}`
	for _, action := range []string{"start", "backup"} {
		var calls []agentCall
		sock := fakeAgent(t, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			calls = append(calls, agentCall{r.Method + " " + r.URL.Path, string(body)})
			if r.URL.Path == "/v1/authorizations" {
				_, _ = w.Write([]byte(`{"handle":"` + testAuthorizationHandle + `","options":{"challenge":"agent-bound"}}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(job))
		})
		audit := &fakeAudit{}
		r := writeEngine(sock, audit)
		begin := send(r, "/server/stepup", `{"action":"`+action+`"}`)
		if begin.Code != http.StatusOK {
			t.Fatalf("%s begin: %d %s", action, begin.Code, begin.Body)
		}
		rec := send(r, "/server/actions/"+action, `{"stepup":{"handle":"`+testAuthorizationHandle+`","assertion":{}}}`)
		if rec.Code != http.StatusAccepted || rec.Body.String() != job {
			t.Fatalf("%s: %d %s", action, rec.Code, rec.Body)
		}
		if len(calls) != 2 || calls[0].path != "POST /v1/authorizations" || calls[0].body != `{"admin_id":"admin-1","action":"`+action+`","arguments":{}}` || calls[1].path != "POST /v1/actions/"+action || calls[1].body != `{"handle":"`+testAuthorizationHandle+`","assertion":{}}` {
			t.Fatalf("%s: agent got %+v", action, calls)
		}
		if len(audit.events) != 3 || audit.events[0].Detail["phase"] != "stepup_begin" || audit.events[1].Detail["phase"] != "requested" {
			t.Fatalf("%s: want begin, requested row then outcome, got %+v", action, audit.events)
		}
		ev := audit.events[2]
		if ev.EventType != EventServerWrite || ev.Result != AuditSuccess || ev.Detail["job_id"] != testJobID || ev.Detail["action"] != action {
			t.Fatalf("%s: audit %+v", action, ev)
		}
	}
}

func TestServerActionRefusesBadInputWithoutCallingAgent(t *testing.T) {
	sock, calls := recordingAgent(t, http.StatusAccepted, "{}")
	audit := &fakeAudit{}
	r := writeEngine(sock, audit)
	cases := []struct {
		target, body string
		want         int
		reason       string
	}{
		{"/server/actions/delete", "", http.StatusNotFound, "unknown_action"},
		{"/server/actions/start", `{"tag":"v1.0.0"}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/backup", `{"archive":"concord-backup-20260101T000000Z.tar.gz"}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/start", `{"force":true}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/backup", `{"stepup":{"handle":"x","assertion":{}}}`, http.StatusForbidden, "stepup_required"},
		{"/server/actions/start", `{}{}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/start", `{"tag":"` + strings.Repeat("x", maxServerActionBody) + `"}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/update", `{"tag":"main"}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/update", `{"tag":"v1.0.0; rm -rf /"}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/restore", `{"archive":"../etc/shadow"}`, http.StatusBadRequest, "invalid_request"},
		{"/server/actions/stop", "", http.StatusForbidden, "stepup_required"},
		{"/server/actions/update", `{"tag":"v1.2.3"}`, http.StatusForbidden, "stepup_required"},
		{"/server/actions/restart", `{"stepup":{"handle":"nothex","assertion":{}}}`, http.StatusForbidden, "stepup_required"},
	}
	for _, tc := range cases {
		rec := send(r, tc.target, tc.body)
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.reason) {
			t.Errorf("%s %.40s: got %d %s", tc.target, tc.body, rec.Code, rec.Body)
		}
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("agent called: %+v", got)
	}
	if len(audit.events) != len(cases) {
		t.Fatalf("audit rows %d, want %d", len(audit.events), len(cases))
	}
	for _, ev := range audit.events {
		if ev.EventType != EventServerWrite || ev.Result != AuditDenied {
			t.Fatalf("audit %+v", ev)
		}
	}
	if audit.events[0].Detail["action"] != "unknown" {
		t.Fatalf("unknown action logged as %v", audit.events[0].Detail["action"])
	}
}

func TestServerActionRelaysAgentRefusals(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   int
		reason string
	}{
		{http.StatusConflict, `{"error":"write_in_progress"}`, http.StatusConflict, "write_in_progress"},
		{http.StatusTooManyRequests, `{"error":"backup_rate_limited"}`, http.StatusTooManyRequests, "backup_rate_limited"},
		{http.StatusForbidden, `{"error":"authorization_denied"}`, http.StatusForbidden, "authorization_denied"},
		{http.StatusServiceUnavailable, `{"error":"authorizer_unavailable"}`, http.StatusServiceUnavailable, "authorizer_unavailable"},
		{http.StatusForbidden, `{"error":"peer_forbidden"}`, http.StatusForbidden, "peer_forbidden"},
		{http.StatusTooManyRequests, `{"error":"authorization_busy"}`, http.StatusTooManyRequests, "authorization_busy"},
		{http.StatusBadRequest, `{"error":"invalid_authorization"}`, http.StatusBadRequest, "invalid_authorization"},
		{http.StatusConflict, `{"error":"security_log_boundary_missing"}`, http.StatusConflict, "security_log_boundary_missing"},
		{http.StatusConflict, `{"error":"update_downgrade_refused"}`, http.StatusConflict, "update_downgrade_refused"},
		{http.StatusConflict, `{"error":"running_version_unknown"}`, http.StatusConflict, "running_version_unknown"},
		{http.StatusServiceUnavailable, `{"error":"writes_disabled"}`, http.StatusServiceUnavailable, "writes_disabled"},
		{http.StatusServiceUnavailable, `{"error":"alerts_not_configured"}`, http.StatusServiceUnavailable, "alerts_not_configured"},
		{http.StatusConflict, `{"appliance":"truenas","error":"appliance_managed"}`, http.StatusConflict, "appliance_managed"},
		{http.StatusConflict, `{"appliance":"<script>","error":"appliance_managed"}`, http.StatusConflict, "appliance_managed"},
		{http.StatusConflict, `{"error":"<script>"}`, http.StatusBadGateway, "agent_error"},
		{http.StatusInternalServerError, `nope`, http.StatusBadGateway, "agent_error"},
		{http.StatusAccepted, `{"id":"short"}`, http.StatusBadGateway, "agent_error"},
	}
	for _, tc := range cases {
		sock, _ := recordingAgent(t, tc.status, tc.body)
		audit := &fakeAudit{}
		rec := send(boundEngine(sock, audit, "backup"), "/server/actions/backup", `{"stepup":{"handle":"`+testAuthorizationHandle+`","assertion":{}}}`)
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.reason) {
			t.Errorf("%s: got %d %s", tc.body, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "<script>") {
			t.Errorf("%s: relayed %s", tc.body, rec.Body)
		}
		// Only a known appliance name is passed on to the panel.
		if named := strings.Contains(rec.Body.String(), `"appliance":"truenas"`); named != strings.Contains(tc.body, "truenas") {
			t.Errorf("%s: appliance relay %s", tc.body, rec.Body)
		}
		ev := audit.events[len(audit.events)-1]
		if ev.Result != AuditFailure || ev.Detail["reason"] != tc.reason {
			t.Errorf("%s: audit %+v", tc.body, ev)
		}
		if started := tc.status == http.StatusAccepted; (ev.Detail["may_have_started"] != nil) != started {
			t.Errorf("%s: may_have_started %v", tc.body, ev.Detail["may_have_started"])
		}
	}
	rec := send(boundEngine("/nonexistent/agent.sock", &fakeAudit{}, "start"), "/server/actions/start", `{"stepup":{"handle":"`+testAuthorizationHandle+`","assertion":{}}}`)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "agent_unavailable") {
		t.Fatalf("no agent: %d %s", rec.Code, rec.Body)
	}
}

func TestServerJobsProxy(t *testing.T) {
	job := `{"id":"` + testJobID + `","state":"succeeded"}`
	sock, calls := recordingAgent(t, http.StatusOK, job)
	audit := &fakeAudit{}
	r := writeEngine(sock, audit)
	if rec := call(r, "/server/jobs/"+testJobID); rec.Code != http.StatusOK || rec.Body.String() != job {
		t.Fatalf("job: %d %s", rec.Code, rec.Body)
	}
	if rec := call(r, "/server/jobs"); rec.Code != http.StatusOK {
		t.Fatalf("jobs: %d %s", rec.Code, rec.Body)
	}
	if rec := call(r, "/server/jobs/NOTHEX"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", rec.Code)
	}
	got := calls()
	if len(got) != 2 || got[0].path != "GET /v1/jobs/"+testJobID || got[1].path != "GET /v1/jobs" {
		t.Fatalf("agent got %+v", got)
	}
	if len(audit.events) != 3 || audit.events[0].EventType != EventServerRead || audit.events[2].Result != AuditDenied {
		t.Fatalf("audit %+v", audit.events)
	}

	for _, tc := range []struct {
		status int
		body   string
		want   int
	}{
		{http.StatusNotFound, `{"error":"unknown_job"}`, http.StatusNotFound},
		{http.StatusInternalServerError, `{}`, http.StatusBadGateway},
		{http.StatusOK, `nope`, http.StatusBadGateway},
	} {
		sock, _ := recordingAgent(t, tc.status, tc.body)
		if rec := call(writeEngine(sock, &fakeAudit{}), "/server/jobs/"+testJobID); rec.Code != tc.want {
			t.Errorf("%d %s: got %d", tc.status, tc.body, rec.Code)
		}
	}
	if rec := call(writeEngine("/nonexistent/agent.sock", &fakeAudit{}), "/server/jobs/"+testJobID); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no agent: %d", rec.Code)
	}
}

func TestServerStepUpBeginRefusesActionsWithoutStepUp(t *testing.T) {
	audit := &fakeAudit{}
	r := writeEngine("/nonexistent/agent.sock", audit)
	bodies := []string{`{"action":"start","tag":"v1.0.0"}`, `{"action":"delete"}`, `{}`, `nope`}
	for _, body := range bodies {
		if rec := send(r, "/server/stepup", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d", body, rec.Code)
		}
	}
	if len(audit.events) != len(bodies) {
		t.Fatalf("audit rows %d", len(audit.events))
	}
	for _, ev := range audit.events {
		if ev.EventType != EventServerWrite || ev.Result != AuditDenied || ev.Detail["phase"] != "stepup_begin" {
			t.Fatalf("audit %+v", ev)
		}
	}
}

func TestServerStepUpBeginFailsClosedOnAgentRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
		reason string
		result string
	}{
		{"denied proof", http.StatusForbidden, `{}`, http.StatusForbidden, "stepup_failed", AuditDenied},
		{"agent unavailable", http.StatusServiceUnavailable, `{}`, http.StatusServiceUnavailable, "stepup_unavailable", AuditFailure},
		{"agent rate limit", http.StatusTooManyRequests, `{}`, http.StatusTooManyRequests, "stepup_unavailable", AuditFailure},
		{"unexpected refusal", http.StatusConflict, `{}`, http.StatusBadGateway, "agent_error", AuditFailure},
		{"invalid authorization", http.StatusOK, `{"handle":"short","options":{}}`, http.StatusBadGateway, "agent_error", AuditFailure},
		{"missing options", http.StatusOK, `{"handle":"` + testAuthorizationHandle + `"}`, http.StatusBadGateway, "agent_error", AuditFailure},
		{"oversized response", http.StatusOK, strings.Repeat("x", maxAgentJob+1), http.StatusBadGateway, "agent_error", AuditFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock, calls := recordingAgent(t, tc.status, tc.body)
			audit := &fakeAudit{}
			rec := send(writeEngine(sock, audit), "/server/stepup", `{"action":"backup"}`)
			if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.reason) {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, tc.want, tc.reason)
			}
			if got := calls(); len(got) != 1 || got[0].path != "POST /v1/authorizations" {
				t.Fatalf("agent calls: %+v", got)
			}
			if len(audit.events) != 1 || audit.events[0].Result != tc.result || audit.events[0].Detail["reason"] != tc.reason {
				t.Fatalf("audit: %+v", audit.events)
			}
		})
	}

	rec := send(writeEngine("/nonexistent/agent.sock", &fakeAudit{}), "/server/stepup", `{"action":"backup"}`)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "stepup_unavailable") {
		t.Fatalf("agent transport failure: %d %s", rec.Code, rec.Body)
	}
}

func TestServerActionFailsClosedWhenAuditIsDown(t *testing.T) {
	sock, calls := recordingAgent(t, http.StatusAccepted, `{"id":"`+testJobID+`"}`)
	rec := send(boundEngine(sock, &fakeAudit{err: errors.New("db down")}, "backup"), "/server/actions/backup", `{"stepup":{"handle":"`+testAuthorizationHandle+`","assertion":{}}}`)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit_unavailable") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("agent called: %+v", got)
	}
}

func TestServerActionOutlivesTheClient(t *testing.T) {
	sock, calls := recordingAgent(t, http.StatusAccepted, `{"id":"`+testJobID+`"}`)
	audit := &fakeAudit{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/server/actions/backup", strings.NewReader(`{"stepup":{"handle":"`+testAuthorizationHandle+`","assertion":{}}}`)).WithContext(ctx)
	boundEngine(sock, audit, "backup").ServeHTTP(httptest.NewRecorder(), req)
	if len(calls()) != 1 {
		t.Fatal("agent not called")
	}
	if ev := audit.events[len(audit.events)-1]; ev.Result != AuditSuccess || ev.Detail["job_id"] != testJobID {
		t.Fatalf("audit %+v", ev)
	}
}

func TestServerStepUpBeginPassesAgentRefusalsThrough(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		result string
	}{
		{http.StatusConflict, "appliance_managed", AuditFailure},
		{http.StatusConflict, "unknown_archive", AuditFailure},
		{http.StatusConflict, "untrusted_backups", AuditFailure},
		{http.StatusBadRequest, "invalid_authorization", AuditFailure},
		{http.StatusTooManyRequests, "authorization_busy", AuditFailure},
		{http.StatusServiceUnavailable, "writes_disabled", AuditFailure},
		{http.StatusServiceUnavailable, "alerts_not_configured", AuditFailure},
		{http.StatusForbidden, "authorization_denied", AuditDenied},
		{http.StatusServiceUnavailable, "authorizer_unavailable", AuditFailure},
		{http.StatusTooManyRequests, "backup_rate_limited", AuditFailure},
		{http.StatusConflict, "update_downgrade_refused", AuditFailure},
		{http.StatusConflict, "running_version_unknown", AuditFailure},
		{http.StatusConflict, "update_requires_checkout", AuditFailure},
		{http.StatusConflict, "update_requires_signers", AuditFailure},
		{http.StatusConflict, "update_requires_backup_key", AuditFailure},
		{http.StatusConflict, "update_check_failed", AuditFailure},
	} {
		t.Run(tc.code, func(t *testing.T) {
			sock, calls := recordingAgent(t, tc.status, `{"error":"`+tc.code+`"}`)
			audit := &fakeAudit{}
			rec := send(writeEngine(sock, audit), "/server/stepup", `{"action":"backup"}`)
			if rec.Code != tc.status || strings.TrimSpace(rec.Body.String()) != `{"error":"`+tc.code+`"}` {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.code)
			}
			if strings.Contains(rec.Body.String(), "stepup_failed") || strings.Contains(rec.Body.String(), "stepup_unavailable") {
				t.Fatalf("refusal shown as a key failure: %s", rec.Body)
			}
			if len(calls()) != 1 || len(audit.events) != 1 || audit.events[0].Result != tc.result || audit.events[0].Detail["reason"] != tc.code {
				t.Fatalf("audit: %+v", audit.events)
			}
		})
	}
}

func TestServerStepUpBeginRelaysOnlyKnownApplianceName(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"error":"appliance_managed","appliance":"truenas"}`, `"appliance":"truenas"`},
		{`{"error":"appliance_managed","appliance":"<script>"}`, `appliance_managed`},
	} {
		sock, _ := recordingAgent(t, http.StatusConflict, tc.body)
		rec := send(writeEngine(sock, &fakeAudit{}), "/server/stepup", `{"action":"start"}`)
		if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "<script>") || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s: %d %s", tc.body, rec.Code, rec.Body)
		}
	}
}

func bindingAgent(t *testing.T) (string, func() []agentCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []agentCall
	sock := fakeAgent(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, agentCall{r.Method + " " + r.URL.Path, string(b)})
		mu.Unlock()
		if r.URL.Path == "/v1/authorizations" {
			_, _ = w.Write([]byte(`{"handle":"` + testAuthorizationHandle + `","options":{}}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"` + testJobID + `"}`))
	})
	return sock, func() []agentCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]agentCall(nil), calls...)
	}
}

const bindingStep = `"stepup":{"handle":"` + testAuthorizationHandle + `","assertion":{}}`

func agentActionCalls(calls []agentCall) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c.path, "POST /v1/actions/") {
			n++
		}
	}
	return n
}

func TestServerActionRejectsArgumentsDifferentFromBegin(t *testing.T) {
	for _, tc := range []struct{ name, action, body, sentKey, sent string }{
		{"other tag", "update", `{"tag":"v9.9.9",` + bindingStep + `}`, "sent_tag", "v9.9.9"},
		{"prerelease tag", "update", `{"tag":"v1.2.3-rc1",` + bindingStep + `}`, "sent_tag", "v1.2.3-rc1"},
		{"other action", "restart", `{` + bindingStep + `}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock, calls := bindingAgent(t)
			audit := &fakeAudit{}
			r := writeEngine(sock, audit)
			if rec := send(r, "/server/stepup", `{"action":"update","tag":"v1.2.3"}`); rec.Code != http.StatusOK {
				t.Fatalf("begin: %d %s", rec.Code, rec.Body)
			}
			rec := send(r, "/server/actions/"+tc.action, tc.body)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "stepup_binding_mismatch") {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if agentActionCalls(calls()) != 0 {
				t.Fatalf("agent called for a mismatch: %+v", calls())
			}
			last := audit.events[len(audit.events)-1]
			if last.Result != AuditDenied || last.Detail["reason"] != "stepup_binding_mismatch" || last.Detail["bound_tag"] != "v1.2.3" {
				t.Fatalf("audit: %+v", last)
			}
			if tc.sentKey != "" && last.Detail[tc.sentKey] != tc.sent {
				t.Fatalf("audit lacks sent args: %+v", last)
			}
			// The mismatch spent the handle: the correct request cannot follow it.
			if rec := send(r, "/server/actions/update", `{"tag":"v1.2.3",`+bindingStep+`}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("retry after mismatch: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestServerActionRejectsUnknownHandle(t *testing.T) {
	sock, calls := bindingAgent(t)
	audit := &fakeAudit{}
	rec := send(writeEngine(sock, audit), "/server/actions/backup", `{`+bindingStep+`}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "stepup_binding_mismatch") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(calls()) != 0 {
		t.Fatalf("agent called: %+v", calls())
	}
}

func TestServerActionRejectsExpiredHandle(t *testing.T) {
	sock, calls := bindingAgent(t)
	r, area := writeEngineArea(sock, &fakeAudit{})
	clock := time.Now()
	area.now = func() time.Time { return clock }
	if rec := send(r, "/server/stepup", `{"action":"backup"}`); rec.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body)
	}
	clock = clock.Add(bindingTTL + time.Second)
	rec := send(r, "/server/actions/backup", `{`+bindingStep+`}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "stepup_binding_mismatch") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if agentActionCalls(calls()) != 0 {
		t.Fatalf("agent called: %+v", calls())
	}
}

func TestServerActionHandleIsSingleUse(t *testing.T) {
	sock, calls := bindingAgent(t)
	r := writeEngine(sock, &fakeAudit{})
	if rec := send(r, "/server/stepup", `{"action":"backup"}`); rec.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body)
	}
	if rec := send(r, "/server/actions/backup", `{`+bindingStep+`}`); rec.Code != http.StatusAccepted {
		t.Fatalf("first use: %d %s", rec.Code, rec.Body)
	}
	rec := send(r, "/server/actions/backup", `{`+bindingStep+`}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "stepup_binding_mismatch") {
		t.Fatalf("reuse: %d %s", rec.Code, rec.Body)
	}
	if agentActionCalls(calls()) != 1 {
		t.Fatalf("agent action calls: %+v", calls())
	}
}

// TestDecodeStrictRefusesTrailingData: one object, then only whitespace. A
// stray ] or } after it is refused too, which dec.More() alone missed.
func TestDecodeStrictRefusesTrailingData(t *testing.T) {
	decode := func(body string) error {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		var dst struct {
			A int `json:"a"`
		}
		return decodeStrict(c, &dst, 1<<10)
	}
	if err := decode("{\"a\":1}\n"); err != nil {
		t.Fatalf("one object: %v", err)
	}
	for _, body := range []string{`{"a":1}{}`, `{"a":1}]`, `{"a":1}}{"a":2}`, `{"a":1} x`} {
		if err := decode(body); err == nil {
			t.Errorf("body %q was accepted", body)
		}
	}
}

func TestEncryptedRestoreSendsTheKeyToTheAgentAndNotToTheAudit(t *testing.T) {
	const archive = "concord-backup-20261106T071500Z.tar.gz.sealed"
	key := strings.Repeat("ab", 32)
	var bodies []string
	sock := fakeAgent(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if r.URL.Path == "/v1/authorizations" {
			_, _ = w.Write([]byte(`{"handle":"` + testAuthorizationHandle + `","options":{"challenge":"agent-bound"}}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"` + testJobID + `","action":"restore","state":"running"}`))
	})
	audit := &fakeAudit{}
	r := writeEngine(sock, audit)
	stepUp := `"stepup":{"handle":"` + testAuthorizationHandle + `","assertion":{}}`
	for _, body := range []string{
		`{"archive":"` + archive + `",` + stepUp + `}`,
		`{"archive":"` + archive + `","archive_key":"short",` + stepUp + `}`,
		`{"archive":"` + strings.TrimSuffix(archive, ".sealed") + `","archive_key":"` + key + `",` + stepUp + `}`,
	} {
		if rec := send(r, "/server/actions/restore", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := send(r, "/server/stepup", `{"action":"restore","archive":"`+archive+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body)
	}
	rec := send(r, "/server/actions/restore", `{"archive":"`+archive+`","archive_key":"`+key+`",`+stepUp+`}`)
	if rec.Code != http.StatusAccepted || strings.Contains(rec.Body.String(), key) {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if len(bodies) != 2 || strings.Contains(bodies[0], key) ||
		bodies[1] != `{"handle":"`+testAuthorizationHandle+`","assertion":{},"archive_key":"`+key+`"}` {
		t.Fatalf("agent got %q", bodies)
	}
	if events := fmt.Sprintf("%+v", audit.events); strings.Contains(events, key) || !strings.Contains(events, archive) {
		t.Fatalf("audit: %s", events)
	}
}
