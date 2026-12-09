package middleware

import (
	"context"
	"net/http"
	"strings"
	"time"

	"multi-tenant-user-management/pkg/response"
	"multi-tenant-user-management/pkg/token"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type PermissionChecker struct {
	DB       *pgxpool.Pool
	Redis    *redis.Client
	CacheTTL time.Duration
}

type PermissionAuthorizer interface {
	HasPermission(context.Context, string, string, string, string) (bool, error)
}

func (p *PermissionChecker) HasPermission(ctx context.Context, tenantID, userID, resource, action string) (bool, error) {
	key := "permissions:" + tenantID + ":" + userID
	// Redis is advisory only. Authorization is also verified against PostgreSQL
	// so revoked roles/permissions cannot remain effective due to stale cache.
	if p.Redis != nil {
		_, _ = p.Redis.SMembers(ctx, key).Result()
	}

	var allowed bool
	err := p.DB.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM user_roles ur
			JOIN role_permissions rp
			 ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
			JOIN permissions p ON p.id = rp.permission_id
			JOIN tenant_users tu
			 ON tu.tenant_id = ur.tenant_id AND tu.user_id = ur.user_id
			JOIN tenants t ON t.id = tu.tenant_id
			JOIN roles r ON r.id = ur.role_id AND r.tenant_id = ur.tenant_id
			JOIN users u ON u.id = ur.user_id
			WHERE ur.tenant_id = $1 AND ur.user_id = $2
			  AND tu.deleted_at IS NULL AND tu.status = 'active'
			  AND t.status = 'active' AND u.deleted_at IS NULL
			  AND r.deleted_at IS NULL AND p.resource = $3 AND p.action = $4
		)`, tenantID, userID, resource, action).Scan(&allowed)
	if err != nil {
		return false, err
	}
	if p.Redis != nil {
		var permissions []string
		rows, err := p.DB.Query(ctx, `
			SELECT DISTINCT p.resource || ':' || p.action
			FROM user_roles ur
			JOIN role_permissions rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
			JOIN roles r ON r.id = ur.role_id AND r.tenant_id = ur.tenant_id
			JOIN permissions p ON p.id = rp.permission_id
			WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND r.deleted_at IS NULL`, tenantID, userID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var permission string
				if rows.Scan(&permission) == nil {
					permissions = append(permissions, permission)
				}
			}
		}
		if len(permissions) == 0 {
			permissions = []string{"__none__"}
		}
		pipe := p.Redis.TxPipeline()
		pipe.Del(ctx, key)
		pipe.SAdd(ctx, key, permissions)
		ttl := p.CacheTTL
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		pipe.Expire(ctx, key, ttl)
		_, _ = pipe.Exec(ctx)
	}
	return allowed, nil
}

func RequirePermission(checker PermissionAuthorizer, resource, action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		tenantID := c.GetString(TenantIDKey)
		userID := c.GetString(UserIDKey)
		if tenantID == "" || userID == "" {
			response.Error(c, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
			return
		}
		allowed, err := checker.HasPermission(c.Request.Context(), tenantID, userID, resource, action)
		if err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to verify permissions")
			return
		}
		if !allowed {
			response.Error(c, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions")
			return
		}
		c.Next()
	}
}

func RequirePlatformAdmin(db *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID := c.GetString(UserIDKey)
		var isAdmin bool
		if err := db.QueryRow(c.Request.Context(), `SELECT is_platform_admin FROM users WHERE id=$1 AND deleted_at IS NULL`, userID).Scan(&isAdmin); err != nil || !isAdmin {
			response.Error(c, http.StatusForbidden, "FORBIDDEN", "Platform administrator access required")
			return
		}
		c.Next()
	}
}

func AuthenticatePlatform(manager *token.Manager, db *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {
		parts := strings.Fields(c.GetHeader("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			response.Error(c, http.StatusUnauthorized, "UNAUTHORIZED", "Valid platform access token is required")
			return
		}
		claims, err := manager.Validate(parts[1], token.PlatformToken)
		if err != nil {
			response.Error(c, http.StatusUnauthorized, "INVALID_TOKEN", "Invalid or expired platform access token")
			return
		}
		var isAdmin bool
		err = db.QueryRow(c.Request.Context(), `SELECT is_platform_admin FROM users WHERE id=$1 AND deleted_at IS NULL`, claims.Subject).Scan(&isAdmin)
		if err != nil || !isAdmin {
			response.Error(c, http.StatusForbidden, "FORBIDDEN", "Platform administrator access required")
			return
		}
		c.Set(UserIDKey, claims.Subject)
		c.Next()
	}
}
