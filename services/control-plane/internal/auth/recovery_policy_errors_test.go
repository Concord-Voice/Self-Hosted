package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type policyErrorMFAChecker struct {
	ambiguousRecoveryMFAChecker
	err error
}

func (s *policyErrorMFAChecker) ValidateRecoveryToken(context.Context, string) (*RecoveryClaims, error) {
	return nil, s.err
}

type countingRecoveryMFAChecker struct {
	ambiguousRecoveryMFAChecker
	calls     int
	lastToken string
	claims    *RecoveryClaims
	err       error
}

func (s *countingRecoveryMFAChecker) ValidateRecoveryToken(_ context.Context, tok string) (*RecoveryClaims, error) {
	s.calls++
	s.lastToken = tok
	return s.claims, s.err
}

func TestRecoveryPolicyUnavailableDoesNotSpendTokenOrCountAuthFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, consumer := range []string{"password reset", "account reset", "device", "social poll", "social create"} {
		for _, unavailable := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/unavailable=%t", consumer, unavailable), func(t *testing.T) {
				mini := miniredis.RunT(t)
				rdb := redis.NewClient(&redis.Options{Addr: mini.Addr()})
				t.Cleanup(func() { require.NoError(t, rdb.Close()) })
				validationErr := errors.New("invalid proof")
				if unavailable {
					validationErr = fmt.Errorf("policy read: %w", ErrRecoveryPolicyUnavailable)
				}
				h := &Handler{redis: rdb, mfaChecker: &policyErrorMFAChecker{err: validationErr}}
				response := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(response)
				c.Request = httptest.NewRequest(http.MethodPost, "/recovery", strings.NewReader(`{"recovery_token":"token","ephemeral_public_key":"key"}`))
				c.Request.Header.Set("Content-Type", "application/json")
				c.Request.RemoteAddr = "192.0.2.1:1234"
				switch consumer {
				case "password reset", "account reset":
					claims, usedKey := h.validateAndConsumeRecoveryToken(c, "token", consumer == "password reset")
					require.Nil(t, claims)
					require.Empty(t, usedKey)
				case "device":
					require.Nil(t, h.validateDeviceRecoveryToken(c, "token"))
				case "social poll":
					c.Request.Header.Set("Authorization", "Bearer token")
					require.Nil(t, h.validateRecoveryTokenParam(c))
				case "social create":
					h.CreateSocialRecoveryRequest(c)
				}
				status := http.StatusUnauthorized
				if unavailable {
					status = http.StatusServiceUnavailable
				}
				require.Equal(t, status, response.Code, response.Body.String())
				keys := mini.Keys()
				if !unavailable && consumer == "password reset" {
					require.Contains(t, keys, "auth_failures:ip:192.0.2.1")
				} else {
					require.Empty(t, keys, "failed validation must neither spend the token nor penalize a dependency outage")
				}
			})
		}
	}
}

func TestValidateRecoveryTokenParam_HeaderOnlyAndNoWorkOnQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)

	missingCases := []struct {
		name   string
		target string
		auth   string
	}{
		{name: "query only", target: "/recovery?recovery_token=secret"},
		{name: "missing header and query", target: "/recovery"},
		{name: "empty bearer", target: "/recovery", auth: "Bearer "},
		{name: "whitespace bearer", target: "/recovery", auth: "Bearer    "},
		{name: "wrong scheme", target: "/recovery", auth: "Basic abc"},
	}

	for _, tc := range missingCases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &countingRecoveryMFAChecker{claims: &RecoveryClaims{}}
			h := &Handler{mfaChecker: stub}
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Request = httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.auth != "" {
				c.Request.Header.Set("Authorization", tc.auth)
			}

			claims := h.validateRecoveryTokenParam(c)
			require.Nil(t, claims)
			require.Equal(t, 0, stub.calls)
			require.Equal(t, http.StatusBadRequest, response.Code)

			var body struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
			require.Contains(t, body.Error, "Authorization: Bearer")
			require.NotContains(t, body.Error, "query parameter")
		})
	}

	validCases := []struct {
		name   string
		target string
	}{
		{name: "valid bearer without query", target: "/recovery"},
		{name: "valid bearer with stray query", target: "/recovery?recovery_token=ignored"},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			expected := &RecoveryClaims{JTI: "jti-123"}
			stub := &countingRecoveryMFAChecker{claims: expected}
			h := &Handler{mfaChecker: stub}
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Request = httptest.NewRequest(http.MethodGet, tc.target, nil)
			c.Request.Header.Set("Authorization", "Bearer valid-token")

			claims := h.validateRecoveryTokenParam(c)
			require.Equal(t, expected, claims)
			require.Equal(t, 1, stub.calls)
			require.Equal(t, "valid-token", stub.lastToken)
		})
	}

	t.Run("invalid or expired token returns 401", func(t *testing.T) {
		stub := &countingRecoveryMFAChecker{err: errors.New("expired")}
		h := &Handler{mfaChecker: stub}
		response := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(response)
		c.Request = httptest.NewRequest(http.MethodGet, "/recovery", nil)
		c.Request.Header.Set("Authorization", "Bearer bad-token")

		claims := h.validateRecoveryTokenParam(c)
		require.Nil(t, claims)
		require.Equal(t, 1, stub.calls)
		require.Equal(t, "bad-token", stub.lastToken)
		require.Equal(t, http.StatusUnauthorized, response.Code)
	})

	t.Run("nil mfaChecker with valid bearer returns 500", func(t *testing.T) {
		h := &Handler{}
		response := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(response)
		c.Request = httptest.NewRequest(http.MethodGet, "/recovery", nil)
		c.Request.Header.Set("Authorization", "Bearer valid-token")

		claims := h.validateRecoveryTokenParam(c)
		require.Nil(t, claims)
		require.Equal(t, http.StatusInternalServerError, response.Code)
	})

	t.Run("nil mfaChecker with query only returns 400", func(t *testing.T) {
		h := &Handler{}
		response := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(response)
		c.Request = httptest.NewRequest(http.MethodGet, "/recovery?recovery_token=secret", nil)

		claims := h.validateRecoveryTokenParam(c)
		require.Nil(t, claims)
		require.Equal(t, http.StatusBadRequest, response.Code)
	})
}

func TestExtractRecoveryTokenParam_NoQueryFallbackAST(t *testing.T) {
	src, err := os.ReadFile("handlers.go")
	require.NoError(t, err)

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "handlers.go", src, 0)
	require.NoError(t, err)

	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		d, ok := decl.(*ast.FuncDecl)
		if ok && d.Recv == nil && d.Name.Name == "extractRecoveryTokenParam" {
			fn = d
			break
		}
	}
	require.NotNil(t, fn, "extractRecoveryTokenParam not found in handlers.go")

	forbiddenSelectors := map[string]bool{
		"Query":      true,
		"GetQuery":   true,
		"QueryArray": true,
		"QueryMap":   true,
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			require.False(t, forbiddenSelectors[node.Sel.Name], "extractRecoveryTokenParam must not call %s", node.Sel.Name)
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				val, unquoteErr := strconv.Unquote(node.Value)
				require.NoError(t, unquoteErr)
				require.NotEqual(t, "recovery_token", val, "extractRecoveryTokenParam must not reference recovery_token literal")
			}
		}
		return true
	})
}
