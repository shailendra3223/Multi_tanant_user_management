package management

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"multi-tenant-user-management/internal/cache"
	"multi-tenant-user-management/internal/middleware"
	"multi-tenant-user-management/pkg/response"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type Handler struct {
	service *Service
	repo    *Repository
	redis   *redis.Client
}

func NewHandler(repo *Repository, clients ...*redis.Client) *Handler {
	handler := &Handler{service: NewService(repo), repo: repo}
	if len(clients) > 0 {
		handler.redis = clients[0]
	}
	return handler
}

func (h *Handler) invalidatePermissionCache(c *gin.Context) {
	if err := cache.InvalidateTenantPermissions(c.Request.Context(), h.redis, tenant(c)); err != nil {
		log.Printf("permission cache invalidation failed for tenant %s: %v", tenant(c), err)
	}
}

func bind(c *gin.Context, dst any) bool {
	if err := c.ShouldBindJSON(dst); err != nil {
		response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return false
	}
	return true
}
func validUUID(c *gin.Context, value string) bool {
	if _, err := uuid.Parse(value); err != nil {
		response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid UUID")
		return false
	}
	return true
}
func pagination(c *gin.Context) (Pagination, bool) {
	p := Pagination{Page: 1, Limit: 20}
	if v := c.Query("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1_000_000 {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "page must be between 1 and 1000000")
			return p, false
		}
		p.Page = n
	}
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "limit must be a positive integer")
			return p, false
		}
		p.Limit = n
	}
	p.Search = c.Query("search")
	if len([]byte(p.Search)) > 255 {
		response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "search must not exceed 255 bytes")
		return p, false
	}
	page, limit := p.normalize()
	p.Page, p.Limit = page, limit
	return p, true
}
func actor(c *gin.Context) string  { return c.GetString(middleware.UserIDKey) }
func tenant(c *gin.Context) string { return c.GetString(middleware.TenantIDKey) }
func mapError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		response.Error(c, http.StatusNotFound, "NOT_FOUND", "Resource not found")
	case errors.Is(err, ErrConflict):
		response.Error(c, http.StatusConflict, "CONFLICT", "Resource already exists")
	case errors.Is(err, ErrForbidden):
		response.Error(c, http.StatusForbidden, "FORBIDDEN", "Operation is not permitted by tenant permissions or administrator safeguards")
	default:
		response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to complete operation")
	}
}

func (h *Handler) CreateTenant(c *gin.Context) {
	var req TenantOnboardingRequest
	if !bind(c, &req) {
		return
	}
	item, err := h.service.CreateTenant(c.Request.Context(), actor(c), req)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusCreated, "Tenant created", item)
}
func (h *Handler) GetTenant(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	item, err := h.repo.GetTenant(c.Request.Context(), c.Param("id"))
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Tenant retrieved", item)
}
func (h *Handler) ListTenants(c *gin.Context) {
	p, ok := pagination(c)
	if !ok {
		return
	}
	items, total, err := h.repo.ListTenants(c.Request.Context(), p.Page, p.Limit, p.Search)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Tenants retrieved", gin.H{"items": items, "total": total, "page": p.Page, "limit": p.Limit})
}
func (h *Handler) UpdateTenant(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	var req TenantRequest
	if !bind(c, &req) {
		return
	}
	item, err := h.repo.UpdateTenant(c.Request.Context(), actor(c), c.Param("id"), req)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Tenant updated", item)
}
func (h *Handler) ActivateTenant(c *gin.Context) { h.setTenantStatus(c, "active") }
func (h *Handler) SuspendTenant(c *gin.Context)  { h.setTenantStatus(c, "suspended") }
func (h *Handler) setTenantStatus(c *gin.Context, status string) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	item, err := h.repo.SetTenantStatus(c.Request.Context(), actor(c), c.Param("id"), status)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Tenant status updated", item)
}

func (h *Handler) ListUsers(c *gin.Context) {
	p, ok := pagination(c)
	if !ok {
		return
	}
	items, total, err := h.repo.ListUsers(c.Request.Context(), tenant(c), p.Page, p.Limit, p.Search)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Users retrieved", gin.H{"items": items, "total": total, "page": p.Page, "limit": p.Limit})
}
func (h *Handler) CreateUser(c *gin.Context) {
	var req UserRequest
	if !bind(c, &req) {
		return
	}
	if req.Password == "" {
		response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Password is required")
		return
	}
	if len([]byte(req.Password)) < 12 || len([]byte(req.Password)) > 72 {
		response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Password must contain 12 to 72 bytes")
		return
	}
	item, err := h.service.CreateUser(c.Request.Context(), tenant(c), actor(c), req)
	if err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusCreated, "User created", item)
}
func (h *Handler) GetUser(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	item, err := h.repo.GetUser(c.Request.Context(), tenant(c), c.Param("id"))
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "User retrieved", item)
}
func (h *Handler) UpdateUser(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	var req UserUpdateRequest
	if !bind(c, &req) {
		return
	}
	item, err := h.repo.UpdateUser(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "User updated", item)
}
func (h *Handler) DeleteUser(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	if err := h.repo.DeleteUserMembership(c.Request.Context(), tenant(c), actor(c), c.Param("id")); err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusOK, "User membership deleted", nil)
}
func (h *Handler) SetMembership(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	var req MembershipRequest
	if !bind(c, &req) {
		return
	}
	if err := h.repo.SetMembershipStatus(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req.Status); err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusOK, "Membership status updated", nil)
}
func (h *Handler) AssociateUser(c *gin.Context) {
	var req AssociateRequest
	if !bind(c, &req) {
		return
	}
	item, err := h.repo.AssociateUser(c.Request.Context(), tenant(c), actor(c), req.Email)
	if err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusOK, "User associated", item)
}

func (h *Handler) ListRoles(c *gin.Context) {
	p, ok := pagination(c)
	if !ok {
		return
	}
	items, total, err := h.repo.ListRoles(c.Request.Context(), tenant(c), p.Page, p.Limit)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Roles retrieved", gin.H{"items": items, "total": total, "page": p.Page, "limit": p.Limit})
}
func (h *Handler) CreateRole(c *gin.Context) {
	var req RoleRequest
	if !bind(c, &req) {
		return
	}
	item, err := h.repo.CreateRole(c.Request.Context(), tenant(c), actor(c), req)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusCreated, "Role created", item)
}
func (h *Handler) GetRole(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	item, err := h.repo.GetRole(c.Request.Context(), tenant(c), c.Param("id"))
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Role retrieved", item)
}
func (h *Handler) UpdateRole(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	var req RoleRequest
	if !bind(c, &req) {
		return
	}
	item, err := h.repo.UpdateRole(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Role updated", item)
}
func (h *Handler) DeleteRole(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	if err := h.repo.DeleteRole(c.Request.Context(), tenant(c), actor(c), c.Param("id")); err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusOK, "Role deleted", nil)
}
func (h *Handler) AssignRoles(c *gin.Context) { h.roleMutation(c, true) }
func (h *Handler) RemoveRoles(c *gin.Context) { h.roleMutation(c, false) }
func (h *Handler) roleMutation(c *gin.Context, assign bool) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	var req RoleAssignmentRequest
	if !bind(c, &req) {
		return
	}
	var err error
	if assign {
		err = h.repo.AssignRoles(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req.RoleIDs)
	} else {
		err = h.repo.RemoveRoles(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req.RoleIDs)
	}
	if err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusOK, "Role assignment updated", nil)
}
func (h *Handler) GetUserRoles(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	items, err := h.repo.GetUserRoles(c.Request.Context(), tenant(c), c.Param("id"))
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "User roles retrieved", items)
}

func (h *Handler) ListPermissions(c *gin.Context) {
	items, err := h.repo.ListPermissions(c.Request.Context())
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Permissions retrieved", items)
}
func (h *Handler) GetRolePermissions(c *gin.Context) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	items, err := h.repo.GetRolePermissions(c.Request.Context(), tenant(c), c.Param("id"))
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Role permissions retrieved", items)
}
func (h *Handler) AssignPermissions(c *gin.Context) { h.permissionMutation(c, true) }
func (h *Handler) RemovePermissions(c *gin.Context) { h.permissionMutation(c, false) }
func (h *Handler) permissionMutation(c *gin.Context, assign bool) {
	if !validUUID(c, c.Param("id")) {
		return
	}
	var req PermissionAssignmentRequest
	if !bind(c, &req) {
		return
	}
	var err error
	if assign {
		err = h.repo.AssignPermissions(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req.PermissionIDs)
	} else {
		err = h.repo.RemovePermissions(c.Request.Context(), tenant(c), actor(c), c.Param("id"), req.PermissionIDs)
	}
	if err != nil {
		mapError(c, err)
		return
	}
	h.invalidatePermissionCache(c)
	response.Success(c, http.StatusOK, "Permission assignment updated", nil)
}
func (h *Handler) EffectivePermissions(c *gin.Context) {
	if c.Param("id") != "" && !validUUID(c, c.Param("id")) {
		return
	}
	id := c.Param("id")
	if id == "" {
		id = actor(c)
	}
	items, err := h.repo.EffectivePermissions(c.Request.Context(), tenant(c), id)
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Effective permissions retrieved", items)
}
func (h *Handler) ListAudit(c *gin.Context) {
	p, ok := pagination(c)
	if !ok {
		return
	}
	var fromDate, toDate time.Time
	if c.Query("from") != "" {
		parsed, err := time.Parse("2006-01-02", c.Query("from"))
		if err != nil {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "from must be YYYY-MM-DD")
			return
		}
		fromDate = parsed
	}
	if c.Query("to") != "" {
		parsed, err := time.Parse("2006-01-02", c.Query("to"))
		if err != nil {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "to must be YYYY-MM-DD")
			return
		}
		toDate = parsed
	}
	if !fromDate.IsZero() && !toDate.IsZero() && toDate.Before(fromDate) {
		response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "to must not be before from")
		return
	}
	items, total, err := h.repo.ListAudit(c.Request.Context(), tenant(c), p.Page, p.Limit, c.Query("action"), c.Query("from"), c.Query("to"))
	if err != nil {
		mapError(c, err)
		return
	}
	response.Success(c, http.StatusOK, "Audit logs retrieved", gin.H{"items": items, "total": total, "page": p.Page, "limit": p.Limit})
}
