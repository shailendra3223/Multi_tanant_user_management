package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"multi-tenant-user-management/internal/auth"
	"multi-tenant-user-management/internal/middleware"
	"multi-tenant-user-management/pkg/response"
	"multi-tenant-user-management/pkg/token"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func integrationDB(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is unset; isolated PostgreSQL integration tests were not run")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}
	if !strings.HasSuffix(config.ConnConfig.Database, "_test") {
		t.Fatalf("refusing integration database %q; name must end with _test", config.ConnConfig.Database)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect isolated integration database: %v", err)
	}
	schema := "it_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := adminPool.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated integration schema: %v", err)
	}

	config, err = pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	testPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		_, _ = adminPool.Exec(ctx, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
		adminPool.Close()
		t.Fatalf("connect isolated schema pool: %v", err)
	}
	t.Cleanup(func() {
		testPool.Close()
		dropCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := adminPool.Exec(dropCtx, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop isolated integration schema: %v", err)
		}
		adminPool.Close()
	})
	_, currentFile, _, _ := runtime.Caller(0)
	migrationDir := filepath.Join(filepath.Dir(currentFile), "..", "..", "migrations")
	for _, name := range []string{
		"000001_init_schema.up.sql",
		"000002_seed_permissions.up.sql",
		"000003_rbac_indexes.up.sql",
		"000004_tenant_user_profile.up.sql",
		"000005_tenant_admin_and_refresh_families.up.sql",
	} {
		sql, err := os.ReadFile(filepath.Join(migrationDir, name))
		if err != nil {
			t.Fatalf("read migration %s: %v", name, err)
		}
		if _, err := testPool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("apply migration %s in isolated schema: %v", name, err)
		}
	}
	return testPool, adminPool
}

func TestIntegration_ManagementIsolationAuthorizationAndAuthLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, _ := integrationDB(t)
	ctx := context.Background()
	repo := NewRepository(db)
	password := "test-password-is-long-enough"
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	var actorID string
	if err := db.QueryRow(ctx, `INSERT INTO users(email,password_hash,first_name,last_name) VALUES($1,$2,'Shared','Identity') RETURNING id`, "actor@example.test", string(passwordHash)).Scan(&actorID); err != nil {
		t.Fatal(err)
	}
	var tenantA, tenantB, sharedUserID, readPermissionID string

	t.Run("tenant onboarding provisions the first administrator atomically", func(t *testing.T) {
		var platformAdminID string
		if err := db.QueryRow(ctx, `
			INSERT INTO users(email,password_hash,first_name,last_name,is_platform_admin)
			VALUES('onboarding-platform@example.test',$1,'Platform','Admin',TRUE)
			RETURNING id
		`, string(passwordHash)).Scan(&platformAdminID); err != nil {
			t.Fatal(err)
		}
		manager := token.NewManager("integration-test-secret-must-be-longer-than-32-bytes", time.Minute, time.Hour)
		platformToken, err := manager.GeneratePlatformAccessToken(platformAdminID)
		if err != nil {
			t.Fatal(err)
		}
		router := gin.New()
		router.POST("/platform/tenants", middleware.AuthenticatePlatform(manager, db), NewHandler(repo).CreateTenant)
		request := httptest.NewRequest(http.MethodPost, "/platform/tenants", strings.NewReader(`{
			"name":"Onboarded Tenant","code":"ONBOARDED",
			"admin_email":"first-admin@example.test","admin_password":"test-password-is-long-enough",
			"admin_first_name":"First","admin_last_name":"Admin"
		}`))
		request.Header.Set("Authorization", "Bearer "+platformToken)
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusCreated {
			t.Fatalf("tenant onboarding endpoint returned %d: %s", recorder.Code, recorder.Body.String())
		}
		var created struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.NewDecoder(recorder.Body).Decode(&created); err != nil {
			t.Fatal(err)
		}
		onboardedTenantID := created.Data.ID
		if onboardedTenantID == "" {
			t.Fatal("tenant onboarding endpoint did not return tenant ID")
		}
		service := NewService(repo)
		reusedTenant, err := service.CreateTenant(ctx, actorID, TenantOnboardingRequest{
			Name: "Second Onboarded Tenant", Code: "ONBOARDED-SECOND",
			AdminEmail: "first-admin@example.test", AdminPassword: "different-valid-password",
			AdminFirstName: "Reused", AdminLastName: "Admin",
		})
		if err != nil {
			t.Fatalf("onboard tenant with a shared identity: %v", err)
		}
		reusedAdmin, err := auth.NewService(auth.NewRepository(db), manager, time.Minute, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reusedAdmin.Login(ctx, auth.LoginRequest{
			Email: "first-admin@example.test", Password: password, TenantCode: "ONBOARDED-SECOND",
		}); err != nil {
			t.Fatalf("onboarding changed existing shared identity credentials: %v", err)
		}
		if reusedTenant["id"] == onboardedTenantID {
			t.Fatal("onboarding returned the same tenant for distinct tenant codes")
		}
		var adminID, adminRoleID string
		if err := db.QueryRow(ctx, `SELECT id FROM users WHERE email='first-admin@example.test'`).Scan(&adminID); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(ctx, `
			SELECT r.id
			FROM roles r
			JOIN user_roles ur ON ur.tenant_id=r.tenant_id AND ur.role_id=r.id
			WHERE r.tenant_id=$1 AND ur.user_id=$2 AND r.is_tenant_admin
		`, onboardedTenantID, adminID).Scan(&adminRoleID); err != nil {
			t.Fatalf("first administrator role missing: %v", err)
		}
		if roles, err := repo.GetUserRoles(ctx, onboardedTenantID, adminID); err != nil || len(roles) != 1 {
			t.Fatalf("first administrator membership/role missing: roles=%v err=%v", roles, err)
		}
		if permissions, err := repo.EffectivePermissions(ctx, onboardedTenantID, adminID); err != nil || len(permissions) == 0 {
			t.Fatalf("first administrator permissions missing: permissions=%v err=%v", permissions, err)
		}
		authService, err := auth.NewService(auth.NewRepository(db), manager, time.Minute, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		adminLogin, err := authService.Login(ctx, auth.LoginRequest{
			Email: "first-admin@example.test", Password: password, TenantCode: "ONBOARDED",
		})
		if err != nil || adminLogin.User.ID != adminID {
			t.Fatalf("first administrator cannot log in: login=%+v err=%v", adminLogin, err)
		}

		if err := repo.DeleteUserMembership(ctx, onboardedTenantID, actorID, adminID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("deleting the last administrator membership should be forbidden, got %v", err)
		}
		if err := repo.DeleteUserMembership(ctx, onboardedTenantID, adminID, adminID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("self-deletion should be forbidden, got %v", err)
		}
		if err := repo.SetMembershipStatus(ctx, onboardedTenantID, actorID, adminID, "suspended"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("suspending the last administrator should be forbidden, got %v", err)
		}
		if err := repo.SetMembershipStatus(ctx, onboardedTenantID, adminID, adminID, "suspended"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("self-suspension should be forbidden, got %v", err)
		}
		if err := repo.RemoveRoles(ctx, onboardedTenantID, actorID, adminID, []string{adminRoleID}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("removing the last administrator role should be forbidden, got %v", err)
		}
		if err := repo.DeleteRole(ctx, onboardedTenantID, actorID, adminRoleID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("deleting the tenant administrator role should be forbidden, got %v", err)
		}
		adminPermissions, err := repo.GetRolePermissions(ctx, onboardedTenantID, adminRoleID)
		if err != nil || len(adminPermissions) == 0 {
			t.Fatalf("tenant administrator permissions missing: permissions=%v err=%v", adminPermissions, err)
		}
		adminPermissionID := adminPermissions[0]["id"].(string)
		if err := repo.RemovePermissions(ctx, onboardedTenantID, actorID, adminRoleID, []string{adminPermissionID}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("removing permissions from protected administrator role should be forbidden, got %v", err)
		}
	})

	t.Run("tenant CRUD and uniqueness", func(t *testing.T) {
		tenantItemA, err := repo.CreateTenant(ctx, actorID, TenantRequest{Name: "Tenant A", Code: "TENANT-A"})
		if err != nil {
			t.Fatal(err)
		}
		tenantItemB, err := repo.CreateTenant(ctx, actorID, TenantRequest{Name: "Tenant B", Code: "TENANT-B"})
		if err != nil {
			t.Fatal(err)
		}
		tenantA = tenantItemA["id"].(string)
		tenantB = tenantItemB["id"].(string)
		if _, err := db.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2),($3,$2)`, tenantA, actorID, tenantB); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CreateTenant(ctx, actorID, TenantRequest{Name: "Duplicate", Code: "tenant-a"}); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected duplicate tenant code conflict, got %v", err)
		}
		items, total, err := repo.ListTenants(ctx, 1, 100, "TENANT-")
		if err != nil || total != 2 || len(items) != 2 {
			t.Fatalf("tenant listing: items=%d total=%d err=%v", len(items), total, err)
		}
		if _, err := repo.UpdateTenant(ctx, actorID, tenantA, TenantRequest{Name: "Tenant A Updated", Code: "TENANT-A-UPDATED"}); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.SetTenantStatus(ctx, actorID, tenantA, "suspended"); err != nil {
			t.Fatal(err)
		}
		if item, err := repo.GetTenant(ctx, tenantA); err != nil || item["status"] != "suspended" {
			t.Fatalf("suspend tenant: item=%v err=%v", item, err)
		}
		if _, err := repo.SetTenantStatus(ctx, actorID, tenantA, "active"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("user CRUD preserves shared identity", func(t *testing.T) {
		reqA := UserRequest{Email: "shared@example.test", Password: password, FirstName: "A first name", LastName: "A last name"}
		userA, err := repo.CreateUser(ctx, tenantA, actorID, string(passwordHash), reqA)
		if err != nil {
			t.Fatal(err)
		}
		userID := userA["id"].(string)
		reqB := UserRequest{Email: reqA.Email, Password: "some-other-secret", FirstName: "B first name", LastName: "B last name"}
		userB, err := repo.CreateUser(ctx, tenantB, actorID, "should-not-replace-password-hash", reqB)
		if err != nil {
			t.Fatal(err)
		}
		if userB["id"] != userID {
			t.Fatalf("expected global identity reuse, got %v and %v", userID, userB["id"])
		}
		if _, err := repo.UpdateUser(ctx, tenantA, actorID, userID, UserUpdateRequest{FirstName: "A updated", LastName: "Family"}); err != nil {
			t.Fatal(err)
		}
		gotA, err := repo.GetUser(ctx, tenantA, userID)
		if err != nil || gotA["first_name"] != "A updated" || gotA["email"] != reqA.Email {
			t.Fatalf("tenant-local update: got=%v err=%v", gotA, err)
		}
		gotB, err := repo.GetUser(ctx, tenantB, userID)
		if err != nil || gotB["first_name"] != "B first name" {
			t.Fatalf("tenant B profile changed: got=%v err=%v", gotB, err)
		}
		var globalFirstName, storedHash string
		if err := db.QueryRow(ctx, `SELECT first_name,password_hash FROM users WHERE id=$1`, userID).Scan(&globalFirstName, &storedHash); err != nil {
			t.Fatal(err)
		}
		if globalFirstName != "A first name" || storedHash != string(passwordHash) {
			t.Fatalf("tenant update overwrote shared identity or credentials")
		}
		authRepository := auth.NewRepository(db)
		loginUserA, err := authRepository.FindLoginUser(ctx, reqA.Email, "TENANT-A-UPDATED")
		if err != nil || loginUserA.FirstName != "A updated" || loginUserA.LastName != "Family" {
			t.Fatalf("tenant A authentication profile mismatch: user=%+v err=%v", loginUserA, err)
		}
		loginUserB, err := authRepository.FindLoginUser(ctx, reqA.Email, "TENANT-B")
		if err != nil || loginUserB.FirstName != "B first name" || loginUserB.LastName != "B last name" {
			t.Fatalf("tenant B authentication profile mismatch: user=%+v err=%v", loginUserB, err)
		}
		items, total, err := repo.ListUsers(ctx, tenantA, 1, 20, "updated")
		if err != nil || total != 1 || len(items) != 1 {
			t.Fatalf("user search/pagination: total=%d items=%d err=%v", total, len(items), err)
		}
		sharedUserID = userID
	})

	if sharedUserID == "" {
		t.Fatal("shared user fixture ID unavailable")
	}
	var otherUserID string
	if _, err := db.Exec(ctx, `INSERT INTO users(email,password_hash,first_name,last_name) VALUES('only-b@example.test','not-a-login-hash','Tenant','B')`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT id FROM users WHERE email='only-b@example.test'`).Scan(&otherUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, tenantB, otherUserID); err != nil {
		t.Fatal(err)
	}

	t.Run("role CRUD permission assignment and cross tenant rejection", func(t *testing.T) {
		roleA, err := repo.CreateRole(ctx, tenantA, actorID, RoleRequest{Name: "Tenant A Role", Description: "initial"})
		if err != nil {
			t.Fatal(err)
		}
		roleB, err := repo.CreateRole(ctx, tenantB, actorID, RoleRequest{Name: "Tenant B Role"})
		if err != nil {
			t.Fatal(err)
		}
		roleAID := roleA["id"].(string)
		roleBID := roleB["id"].(string)
		if _, err := repo.CreateRole(ctx, tenantA, actorID, RoleRequest{Name: "tenant a role"}); !errors.Is(err, ErrConflict) {
			t.Fatalf("role names should be unique within a tenant, got %v", err)
		}
		roles, roleCount, err := repo.ListRoles(ctx, tenantA, 1, 100)
		if err != nil || roleCount != 1 || len(roles) != 1 {
			t.Fatalf("role listing: total=%d items=%d err=%v", roleCount, len(roles), err)
		}
		if _, err := repo.GetRole(ctx, tenantA, roleBID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant role read should be 404/not found, got %v", err)
		}
		if _, err := repo.UpdateRole(ctx, tenantA, actorID, roleBID, RoleRequest{Name: "stolen"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant role update should be rejected, got %v", err)
		}
		if err := repo.DeleteRole(ctx, tenantA, actorID, roleBID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant role delete should be rejected, got %v", err)
		}
		if _, err := repo.UpdateRole(ctx, tenantA, actorID, roleAID, RoleRequest{Name: "Tenant A Role Updated", Description: "updated"}); err != nil {
			t.Fatal(err)
		}
		permissions, err := repo.ListPermissions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var readPerm, deletePerm string
		for _, p := range permissions {
			if p["resource"] == "user" && p["action"] == "read" {
				readPerm = p["id"].(string)
			}
			if p["resource"] == "user" && p["action"] == "delete" {
				deletePerm = p["id"].(string)
			}
		}
		if readPerm == "" || deletePerm == "" {
			t.Fatal("seeded user permissions missing")
		}
		if err := repo.AssignPermissions(ctx, tenantA, actorID, roleBID, []string{readPerm}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant permission assignment should be rejected, got %v", err)
		}
		if err := repo.RemovePermissions(ctx, tenantA, actorID, roleBID, []string{readPerm}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant permission removal should be rejected, got %v", err)
		}
		if _, err := repo.GetRolePermissions(ctx, tenantA, roleBID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant permission read should be rejected, got %v", err)
		}
		if err := repo.AssignPermissions(ctx, tenantA, actorID, roleAID, []string{readPerm}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("actor must not grant a permission it does not have, got %v", err)
		}

		if err := repo.AssignRoles(ctx, tenantA, actorID, otherUserID, []string{roleAID}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant user role assignment should be rejected, got %v", err)
		}
		if err := repo.AssignRoles(ctx, tenantA, actorID, sharedUserID, []string{roleBID}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant role assignment should be rejected, got %v", err)
		}
		if err := repo.RemoveRoles(ctx, tenantA, actorID, sharedUserID, []string{roleBID}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant role removal should be rejected, got %v", err)
		}

		// Give the actor the read permission, then exercise assignment and removal.
		if _, err := db.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,$3)`, tenantA, roleAID, readPerm); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, tenantA, actorID, roleAID); err != nil {
			t.Fatal(err)
		}
		if err := repo.AssignRoles(ctx, tenantA, actorID, sharedUserID, []string{roleAID}); err != nil {
			t.Fatal(err)
		}
		assignedRoles, err := repo.GetUserRoles(ctx, tenantA, sharedUserID)
		if err != nil || len(assignedRoles) != 1 {
			t.Fatalf("assigned roles were not retrieved: roles=%d err=%v", len(assignedRoles), err)
		}
		effectivePermissions, err := repo.EffectivePermissions(ctx, tenantA, sharedUserID)
		if err != nil || len(effectivePermissions) != 1 || effectivePermissions[0]["permission"] != "user:read" {
			t.Fatalf("unexpected effective permissions: %v err=%v", effectivePermissions, err)
		}
		targetRole, err := repo.CreateRole(ctx, tenantA, actorID, RoleRequest{Name: "Permission target"})
		if err != nil {
			t.Fatal(err)
		}
		targetRoleID := targetRole["id"].(string)
		if err := repo.AssignPermissions(ctx, tenantA, actorID, targetRoleID, []string{readPerm}); err != nil {
			t.Fatal(err)
		}
		if len(mustRolePermissions(t, repo, tenantA, targetRoleID)) != 1 {
			t.Fatal("expected role permission to be visible")
		}
		if err := repo.AssignPermissions(ctx, tenantA, actorID, targetRoleID, []string{deletePerm}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("actor must not grant a permission it lacks, got %v", err)
		}
		if err := repo.RemovePermissions(ctx, tenantA, actorID, targetRoleID, []string{readPerm}); err != nil {
			t.Fatal(err)
		}
		if err := repo.RemoveRoles(ctx, tenantA, actorID, sharedUserID, []string{roleAID}); err != nil {
			t.Fatal(err)
		}
		assignedRoles, err = repo.GetUserRoles(ctx, tenantA, sharedUserID)
		if err != nil || len(assignedRoles) != 0 {
			t.Fatalf("role removal did not clear assignments: roles=%d err=%v", len(assignedRoles), err)
		}
		if err := repo.DeleteRole(ctx, tenantA, actorID, roleAID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.GetRole(ctx, tenantA, roleAID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("soft-deleted role should not be retrievable, got %v", err)
		}
		if err := repo.AssignPermissions(ctx, tenantA, actorID, targetRoleID, []string{deletePerm}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("permissions from a deleted actor role must not authorize grants, got %v", err)
		}
		if err := repo.DeleteRole(ctx, tenantA, actorID, targetRoleID); err != nil {
			t.Fatal(err)
		}
		readPermissionID = readPerm
	})

	t.Run("cross tenant user CRUD returns not found", func(t *testing.T) {
		if _, err := repo.GetUser(ctx, tenantA, otherUserID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant user read expected not found, got %v", err)
		}
		if _, err := repo.UpdateUser(ctx, tenantA, actorID, otherUserID, UserUpdateRequest{FirstName: "Changed", LastName: "Name"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant user update expected not found, got %v", err)
		}
		if err := repo.DeleteUserMembership(ctx, tenantA, actorID, otherUserID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant user delete expected not found, got %v", err)
		}
	})

	t.Run("membership status and tenant-local soft deletion", func(t *testing.T) {
		authRepository := auth.NewRepository(db)
		if err := repo.SetMembershipStatus(ctx, tenantA, actorID, sharedUserID, "suspended"); err != nil {
			t.Fatal(err)
		}
		active, err := authRepository.IsActiveMember(ctx, tenantA, sharedUserID)
		if err != nil || active {
			t.Fatalf("suspended membership must be inactive, active=%v err=%v", active, err)
		}
		if err := repo.SetMembershipStatus(ctx, tenantA, actorID, sharedUserID, "active"); err != nil {
			t.Fatal(err)
		}
		if err := repo.DeleteUserMembership(ctx, tenantA, actorID, sharedUserID); err != nil {
			t.Fatal(err)
		}
		active, err = authRepository.IsActiveMember(ctx, tenantA, sharedUserID)
		if err != nil || active {
			t.Fatalf("soft-deleted membership must be inactive, active=%v err=%v", active, err)
		}
		if _, err := repo.GetUser(ctx, tenantA, sharedUserID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted tenant membership should be hidden, got %v", err)
		}
		if _, err := repo.GetUser(ctx, tenantB, sharedUserID); err != nil {
			t.Fatalf("deleting one membership must preserve another: %v", err)
		}
	})

	t.Run("HTTP 401 403 404 and suspended/deleted membership", func(t *testing.T) {
		var roleID string
		if err := db.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'HTTP reader') RETURNING id`, tenantA).Scan(&roleID); err != nil {
			t.Fatal(err)
		}
		readID := readPermissionID
		if readID == "" {
			t.Fatal("read permission fixture missing")
		}
		if _, err := db.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,$3)`, tenantA, roleID, readID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, tenantA, actorID, roleID); err != nil {
			t.Fatal(err)
		}
		unauthorizedID, err := repo.CreateUser(ctx, tenantA, actorID, string(passwordHash), UserRequest{Email: "no-permissions@example.test", Password: password, FirstName: "No", LastName: "Permissions"})
		if err != nil {
			t.Fatal(err)
		}
		manager := token.NewManager("integration-test-secret-must-be-longer-than-32-bytes", time.Minute, time.Hour)
		router := gin.New()
		checker := &middleware.PermissionChecker{DB: db}
		handler := NewHandler(repo)
		router.GET("/users/:id", middleware.Authenticate(manager, auth.NewRepository(db)), middleware.RequirePermission(checker, "user", "read"), handler.GetUser)
		noToken := httptest.NewRecorder()
		router.ServeHTTP(noToken, httptest.NewRequest(http.MethodGet, "/users/"+sharedUserID, nil))
		if noToken.Code != http.StatusUnauthorized {
			t.Fatalf("missing authentication expected 401, got %d", noToken.Code)
		}
		unauthorizedToken, err := manager.GenerateAccessToken(unauthorizedID["id"].(string), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		forbidden := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/users/"+sharedUserID, nil)
		req.Header.Set("Authorization", "Bearer "+unauthorizedToken)
		router.ServeHTTP(forbidden, req)
		if forbidden.Code != http.StatusForbidden {
			t.Fatalf("missing permission expected 403, got %d: %s", forbidden.Code, forbidden.Body.String())
		}
		actorToken, err := manager.GenerateAccessToken(actorID, tenantA)
		if err != nil {
			t.Fatal(err)
		}
		crossTenant := httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/users/"+otherUserID, nil)
		req.Header.Set("Authorization", "Bearer "+actorToken)
		router.ServeHTTP(crossTenant, req)
		if crossTenant.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant resource expected 404, got %d: %s", crossTenant.Code, crossTenant.Body.String())
		}
		if _, err := db.Exec(ctx, `UPDATE tenants SET status='suspended' WHERE id=$1`, tenantA); err != nil {
			t.Fatal(err)
		}
		suspended := httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/users/"+sharedUserID, nil)
		req.Header.Set("Authorization", "Bearer "+actorToken)
		router.ServeHTTP(suspended, req)
		if suspended.Code != http.StatusForbidden {
			t.Fatalf("suspended tenant expected 403, got %d", suspended.Code)
		}
		if _, err := db.Exec(ctx, `UPDATE tenants SET status='active' WHERE id=$1`, tenantA); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `UPDATE tenant_users SET deleted_at=NOW() WHERE tenant_id=$1 AND user_id=$2`, tenantA, actorID); err != nil {
			t.Fatal(err)
		}
		deleted := httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/users/"+sharedUserID, nil)
		req.Header.Set("Authorization", "Bearer "+actorToken)
		router.ServeHTTP(deleted, req)
		if deleted.Code != http.StatusForbidden {
			t.Fatalf("soft-deleted membership expected 403, got %d", deleted.Code)
		}
	})

	t.Run("platform administrator authorization and audit", func(t *testing.T) {
		adminHash, err := bcrypt.GenerateFromPassword([]byte("platform-admin-test-password"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		var platformAdminID string
		if err := db.QueryRow(ctx, `INSERT INTO users(email,password_hash,first_name,last_name,is_platform_admin) VALUES('platform@example.test',$1,'Platform','Admin',true) RETURNING id`, string(adminHash)).Scan(&platformAdminID); err != nil {
			t.Fatal(err)
		}
		manager := token.NewManager("integration-test-secret-must-be-longer-than-32-bytes", time.Minute, time.Hour)
		router := gin.New()
		router.GET("/platform/tenants", middleware.AuthenticatePlatform(manager, db), func(c *gin.Context) {
			response.Success(c, http.StatusOK, "platform", nil)
		})
		adminToken, err := manager.GeneratePlatformAccessToken(platformAdminID)
		if err != nil {
			t.Fatal(err)
		}
		adminResponse := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/platform/tenants", nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		router.ServeHTTP(adminResponse, req)
		if adminResponse.Code != http.StatusOK {
			t.Fatalf("platform admin request expected 200, got %d: %s", adminResponse.Code, adminResponse.Body.String())
		}
		nonAdminToken, err := manager.GeneratePlatformAccessToken(actorID)
		if err != nil {
			t.Fatal(err)
		}
		forbidden := httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/platform/tenants", nil)
		req.Header.Set("Authorization", "Bearer "+nonAdminToken)
		router.ServeHTTP(forbidden, req)
		if forbidden.Code != http.StatusForbidden {
			t.Fatalf("non-admin platform token expected 403, got %d", forbidden.Code)
		}
		logs, total, err := repo.ListAudit(ctx, tenantB, 1, 100, "user:create", "", "")
		if err != nil || total == 0 || len(logs) == 0 {
			t.Fatalf("expected tenant scoped creation audit, total=%d logs=%d err=%v", total, len(logs), err)
		}
	})

	t.Run("refresh rotation and logout revocation", func(t *testing.T) {
		if _, err := db.Exec(ctx, `UPDATE tenant_users SET deleted_at=NULL,status='active' WHERE tenant_id=$1 AND user_id=$2`, tenantA, actorID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `UPDATE tenants SET status='active' WHERE id=$1`, tenantA); err != nil {
			t.Fatal(err)
		}
		manager := token.NewManager("integration-test-secret-must-be-longer-than-32-bytes", time.Minute, time.Hour)
		service, err := auth.NewService(auth.NewRepository(db), manager, time.Minute, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		login, err := service.Login(ctx, auth.LoginRequest{Email: "actor@example.test", Password: password, TenantCode: "TENANT-A-UPDATED"})
		if err != nil {
			t.Fatal(err)
		}
		refreshed, err := service.Refresh(ctx, auth.RefreshRequest{RefreshToken: login.RefreshToken})
		if err != nil {
			t.Fatal(err)
		}
		sharedLogin, err := service.Login(ctx, auth.LoginRequest{Email: "shared@example.test", Password: password, TenantCode: "TENANT-B"})
		if err != nil {
			t.Fatal(err)
		}
		sharedRefresh, err := service.Refresh(ctx, auth.RefreshRequest{RefreshToken: sharedLogin.RefreshToken})
		if err != nil || sharedRefresh.User.FirstName != "B first name" || sharedRefresh.User.LastName != "B last name" {
			t.Fatalf("refresh must return tenant-local profile: user=%+v err=%v", sharedRefresh, err)
		}
		if _, err := service.Refresh(ctx, auth.RefreshRequest{RefreshToken: login.RefreshToken}); !errors.Is(err, auth.ErrInvalidSession) {
			t.Fatalf("old refresh token should be rejected, got %v", err)
		}
		if err := service.Logout(ctx, auth.RefreshRequest{RefreshToken: refreshed.RefreshToken}); !errors.Is(err, auth.ErrInvalidSession) {
			t.Fatalf("reusing an old refresh token should revoke its family, got logout error %v", err)
		}
		if err := service.Logout(ctx, auth.RefreshRequest{RefreshToken: sharedRefresh.RefreshToken}); err != nil {
			t.Fatal(err)
		}
		freshLogin, err := service.Login(ctx, auth.LoginRequest{Email: "actor@example.test", Password: password, TenantCode: "TENANT-A-UPDATED"})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Logout(ctx, auth.RefreshRequest{RefreshToken: freshLogin.RefreshToken}); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Refresh(ctx, auth.RefreshRequest{RefreshToken: freshLogin.RefreshToken}); !errors.Is(err, auth.ErrInvalidSession) {
			t.Fatalf("logged-out refresh token should be rejected, got %v", err)
		}
	})

	t.Run("tenant-scoped audit filtering", func(t *testing.T) {
		_, totalA, err := repo.ListAudit(ctx, tenantA, 1, 100, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		_, totalB, err := repo.ListAudit(ctx, tenantB, 1, 100, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if totalA == 0 || totalB == 0 {
			t.Fatalf("expected audit logs per tenant, A=%d B=%d", totalA, totalB)
		}
	})
}

func mustRolePermissions(t *testing.T, repo *Repository, tenantID, roleID string) []map[string]any {
	t.Helper()
	permissions, err := repo.GetRolePermissions(context.Background(), tenantID, roleID)
	if err != nil {
		t.Fatal(err)
	}
	return permissions
}
