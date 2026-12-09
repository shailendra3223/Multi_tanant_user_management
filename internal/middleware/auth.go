package middleware

import (
	"context"
	"net/http"
	"strings"

	"multi-tenant-user-management/pkg/response"
	"multi-tenant-user-management/pkg/token"

	"github.com/gin-gonic/gin"
)

const (
	UserIDKey   = "user_id"
	TenantIDKey = "tenant_id"
)

type MembershipChecker interface {
	IsActiveMember(
		ctx context.Context,
		tenantID string,
		userID string,
	) (bool, error)
}

func Authenticate(
	manager *token.Manager,
	membership MembershipChecker,
) gin.HandlerFunc {

	return func(c *gin.Context) {

		header := c.GetHeader("Authorization")
		parts := strings.Fields(header)

		if len(parts) != 2 ||
			!strings.EqualFold(parts[0], "Bearer") {

			response.Error(
				c,
				http.StatusUnauthorized,
				"UNAUTHORIZED",
				"Valid authorization token is required",
			)
			return
		}

		claims, err := manager.Validate(
			parts[1],
			token.AccessToken,
		)

		if err != nil {
			response.Error(
				c,
				http.StatusUnauthorized,
				"INVALID_TOKEN",
				"Invalid or expired access token",
			)
			return
		}

		active, err := membership.IsActiveMember(
			c.Request.Context(),
			claims.TenantID,
			claims.Subject,
		)

		if err != nil {
			response.Error(
				c,
				http.StatusInternalServerError,
				"INTERNAL_ERROR",
				"Unable to verify membership",
			)
			return
		}

		if !active {
			response.Error(
				c,
				http.StatusForbidden,
				"INACTIVE_MEMBERSHIP",
				"Tenant or membership is inactive",
			)
			return
		}

		c.Set(UserIDKey, claims.Subject)
		c.Set(TenantIDKey, claims.TenantID)

		c.Next()
	}
}
