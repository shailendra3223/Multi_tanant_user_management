package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"multi-tenant-user-management/pkg/response"
	"multi-tenant-user-management/pkg/token"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type membershipStub bool

func (m membershipStub) IsActiveMember(context.Context, string, string) (bool, error) {
	return bool(m), nil
}

type permissionStub struct {
	allowed bool
	err     error
}

func (p permissionStub) HasPermission(context.Context, string, string, string, string) (bool, error) {
	return p.allowed, p.err
}

func TestAuthenticateHTTPStatusesAndTenantClaims(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := token.NewManager("middleware-unit-secret-with-more-than-32-bytes", time.Minute, time.Hour)
	userID, tenantID := uuid.NewString(), uuid.NewString()
	validToken, err := manager.GenerateAccessToken(userID, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	routerFor := func(member MembershipChecker) *gin.Engine {
		router := gin.New()
		router.GET("/", Authenticate(manager, member), func(c *gin.Context) {
			response.Success(c, http.StatusOK, "ok", gin.H{"user_id": c.GetString(UserIDKey), "tenant_id": c.GetString(TenantIDKey)})
		})
		return router
	}
	for _, test := range []struct {
		name   string
		token  string
		member MembershipChecker
		want   int
	}{
		{name: "missing token", member: membershipStub(true), want: http.StatusUnauthorized},
		{name: "invalid token", token: "broken", member: membershipStub(true), want: http.StatusUnauthorized},
		{name: "suspended or deleted membership", token: validToken, member: membershipStub(false), want: http.StatusForbidden},
		{name: "active membership", token: validToken, member: membershipStub(true), want: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if test.token != "" {
				req.Header.Set("Authorization", "Bearer "+test.token)
			}
			recorder := httptest.NewRecorder()
			routerFor(test.member).ServeHTTP(recorder, req)
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d", recorder.Code, test.want)
			}
		})
	}
}

func TestRequirePermissionReturns401403AndAllowsAuthorized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name       string
		setClaims  bool
		authorizer PermissionAuthorizer
		want       int
	}{
		{name: "missing claims", want: http.StatusUnauthorized},
		{name: "insufficient permission", setClaims: true, authorizer: permissionStub{}, want: http.StatusForbidden},
		{name: "database error", setClaims: true, authorizer: permissionStub{err: errors.New("db unavailable")}, want: http.StatusInternalServerError},
		{name: "allowed", setClaims: true, authorizer: permissionStub{allowed: true}, want: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/", func(c *gin.Context) {
				if test.setClaims {
					c.Set(UserIDKey, uuid.NewString())
					c.Set(TenantIDKey, uuid.NewString())
				}
				c.Next()
			}, RequirePermission(test.authorizer, "user", "read"), func(c *gin.Context) {
				response.Success(c, http.StatusOK, "ok", nil)
			})
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d", recorder.Code, test.want)
			}
		})
	}
}
