package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"multi-tenant-user-management/internal/auth"
	"multi-tenant-user-management/internal/cache"
	"multi-tenant-user-management/internal/config"
	"multi-tenant-user-management/internal/database"
	"multi-tenant-user-management/internal/management"
	"multi-tenant-user-management/internal/middleware"
	"multi-tenant-user-management/pkg/response"
	"multi-tenant-user-management/pkg/token"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

func tenantIDFromContext(c *gin.Context) string {
	return c.GetString(middleware.TenantIDKey)
}

func respondManagementError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, management.ErrNotFound):
		response.Error(c, http.StatusNotFound, "NOT_FOUND", "Resource not found")
	case errors.Is(err, management.ErrConflict):
		response.Error(c, http.StatusConflict, "CONFLICT", "Resource already exists")
	default:
		response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to complete operation")
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	db, err := database.NewPostgres(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	redisClient, err := cache.NewRedis(ctx, cfg)
	if err != nil {
		return err
	}
	defer redisClient.Close()

	// Initialize JWT token manager.
	tokenManager := token.NewManager(
		cfg.JWTSecret,
		cfg.JWTAccessExpiry,
		cfg.JWTRefreshExpiry,
	)

	// Dependency injection.
	authRepository := auth.NewRepository(db)

	authService, err := auth.NewService(
		authRepository,
		tokenManager,
		cfg.JWTAccessExpiry,
		cfg.JWTRefreshExpiry,
	)

	if err != nil {
		return err
	}

	authHandler := auth.NewHandler(authService)

	if cfg.AppEnv == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.Default()

	if err := router.SetTrustedProxies(nil); err != nil {
		return err
	}

	// Health check API.
	router.GET("/health", func(c *gin.Context) {

		checkCtx, cancel := context.WithTimeout(
			c.Request.Context(),
			3*time.Second,
		)
		defer cancel()

		dbStatus := "connected"
		redisStatus := "connected"
		status := "healthy"
		statusCode := http.StatusOK

		if err := db.Ping(checkCtx); err != nil {
			dbStatus = "disconnected"
			status = "unhealthy"
			statusCode = http.StatusServiceUnavailable
		}

		if err := redisClient.Ping(checkCtx).Err(); err != nil {
			redisStatus = "disconnected"
		}

		c.JSON(statusCode, gin.H{
			"status":  status,
			"service": "Multi-Tenant User Management API",
			"version": "1.0.0",
			"dependencies": gin.H{
				"postgresql": dbStatus,
				"redis":      redisStatus,
			},
		})
	})

	// API version group.
	api := router.Group("/api/v1")

	// Public authentication routes.
	authRoutes := api.Group("/auth")
	{
		authRoutes.POST("/login", middleware.LoginRateLimit(10, time.Minute), authHandler.Login)
		authRoutes.POST("/refresh", authHandler.Refresh)
		authRoutes.POST("/logout", authHandler.Logout)
	}

	// Protected routes.
	protected := api.Group("")

	protected.Use(
		middleware.Authenticate(
			tokenManager,
			authRepository,
		),
	)

	protected.GET("/auth/me", func(c *gin.Context) {
		response.Success(c, http.StatusOK, "Authenticated successfully", gin.H{
			"user_id": c.GetString(middleware.UserIDKey), "tenant_id": c.GetString(middleware.TenantIDKey),
		})
	})

	// Development-only platform administrator bootstrap.
	api.POST("/platform/bootstrap", middleware.LoginRateLimit(5, time.Minute), func(c *gin.Context) {
		var request struct {
			Email     string `json:"email" binding:"required,email"`
			Password  string `json:"password" binding:"required,min=12,max=72"`
			FirstName string `json:"first_name" binding:"required,max=100"`
			LastName  string `json:"last_name" binding:"required,max=100"`
			Secret    string `json:"bootstrap_secret" binding:"required"`
		}
		if err := c.ShouldBindJSON(&request); err != nil {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid bootstrap request")
			return
		}
		if len([]byte(request.Password)) < 12 || len([]byte(request.Password)) > 72 {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Password must contain 12 to 72 bytes")
			return
		}
		if cfg.AppEnv != "development" || os.Getenv("PLATFORM_ADMIN_BOOTSTRAP_SECRET") == "" || request.Secret != os.Getenv("PLATFORM_ADMIN_BOOTSTRAP_SECRET") {
			response.Error(c, http.StatusForbidden, "FORBIDDEN", "Platform bootstrap is not allowed")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(request.Password), bcrypt.DefaultCost)
		if err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to hash password")
			return
		}
		tx, err := db.Begin(c.Request.Context())
		if err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to bootstrap platform administrator")
			return
		}
		defer tx.Rollback(c.Request.Context())
		if _, err = tx.Exec(c.Request.Context(), `SELECT pg_advisory_xact_lock(794321)`); err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to bootstrap platform administrator")
			return
		}
		var existingAdmin bool
		if err = tx.QueryRow(c.Request.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE is_platform_admin)`).Scan(&existingAdmin); err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to bootstrap platform administrator")
			return
		}
		if existingAdmin {
			response.Error(c, http.StatusConflict, "BOOTSTRAP_COMPLETE", "Platform administrator is already configured")
			return
		}
		var id string
		err = tx.QueryRow(c.Request.Context(), `INSERT INTO users(email,password_hash,first_name,last_name,is_platform_admin) VALUES($1,$2,$3,$4,true) RETURNING id`, strings.ToLower(strings.TrimSpace(request.Email)), string(hash), request.FirstName, request.LastName).Scan(&id)
		if err != nil {
			response.Error(c, http.StatusConflict, "CONFLICT", "Email address is already registered")
			return
		}
		if err = tx.Commit(c.Request.Context()); err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to bootstrap platform administrator")
			return
		}
		response.Success(c, http.StatusCreated, "Platform administrator created", gin.H{"id": id, "email": strings.ToLower(strings.TrimSpace(request.Email))})
	})

	api.POST("/platform/login", middleware.LoginRateLimit(10, time.Minute), func(c *gin.Context) {
		var request struct {
			Email    string `json:"email" binding:"required,email,max=255"`
			Password string `json:"password" binding:"required,max=72"`
		}
		if err := c.ShouldBindJSON(&request); err != nil {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Valid email and password are required")
			return
		}
		var id, passwordHash string
		var isAdmin bool
		err := db.QueryRow(c.Request.Context(), `SELECT id,password_hash,is_platform_admin FROM users WHERE LOWER(email)=LOWER($1) AND deleted_at IS NULL`, strings.TrimSpace(request.Email)).Scan(&id, &passwordHash, &isAdmin)
		if errors.Is(err, pgx.ErrNoRows) {
			passwordHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
			_ = bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(request.Password))
			response.Error(c, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
			return
		}
		if err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to complete platform login")
			return
		}
		passwordErr := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(request.Password))
		if !isAdmin || passwordErr != nil {
			response.Error(c, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
			return
		}
		accessToken, err := tokenManager.GeneratePlatformAccessToken(id)
		if err != nil {
			response.Error(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to create platform session")
			return
		}
		response.Success(c, http.StatusOK, "Platform login successful", gin.H{"access_token": accessToken, "token_type": "Bearer", "expires_in": int64(cfg.JWTAccessExpiry.Seconds())})
	})

	managementRepo := management.NewRepository(db)
	managementHandler := management.NewHandler(managementRepo, redisClient)
	permissionChecker := &middleware.PermissionChecker{DB: db, Redis: redisClient, CacheTTL: cfg.PermissionCacheTTL}

	platform := api.Group("/platform")
	platform.Use(middleware.AuthenticatePlatform(tokenManager, db))
	platform.POST("/tenants", managementHandler.CreateTenant)
	platform.GET("/tenants", managementHandler.ListTenants)
	platform.GET("/tenants/:id", managementHandler.GetTenant)
	platform.PUT("/tenants/:id", managementHandler.UpdateTenant)
	platform.PATCH("/tenants/:id/activate", managementHandler.ActivateTenant)
	platform.PATCH("/tenants/:id/suspend", managementHandler.SuspendTenant)

	users := protected.Group("/users")
	users.GET("", middleware.RequirePermission(permissionChecker, "user", "read"), managementHandler.ListUsers)
	users.POST("", middleware.RequirePermission(permissionChecker, "user", "create"), managementHandler.CreateUser)
	users.POST("/associate", middleware.RequirePermission(permissionChecker, "user", "update"), managementHandler.AssociateUser)
	users.GET("/:id", middleware.RequirePermission(permissionChecker, "user", "read"), managementHandler.GetUser)
	users.PUT("/:id", middleware.RequirePermission(permissionChecker, "user", "update"), managementHandler.UpdateUser)
	users.DELETE("/:id", middleware.RequirePermission(permissionChecker, "user", "delete"), managementHandler.DeleteUser)
	users.PATCH("/:id/membership", middleware.RequirePermission(permissionChecker, "user", "update"), managementHandler.SetMembership)
	users.GET("/:id/roles", middleware.RequirePermission(permissionChecker, "role", "read"), managementHandler.GetUserRoles)
	users.PUT("/:id/roles", middleware.RequirePermission(permissionChecker, "role", "assign"), managementHandler.AssignRoles)
	users.DELETE("/:id/roles", middleware.RequirePermission(permissionChecker, "role", "assign"), managementHandler.RemoveRoles)
	users.GET("/:id/permissions", middleware.RequirePermission(permissionChecker, "permission", "read"), managementHandler.EffectivePermissions)

	roles := protected.Group("/roles")
	roles.GET("", middleware.RequirePermission(permissionChecker, "role", "read"), managementHandler.ListRoles)
	roles.POST("", middleware.RequirePermission(permissionChecker, "role", "create"), managementHandler.CreateRole)
	roles.GET("/:id", middleware.RequirePermission(permissionChecker, "role", "read"), managementHandler.GetRole)
	roles.PUT("/:id", middleware.RequirePermission(permissionChecker, "role", "update"), managementHandler.UpdateRole)
	roles.DELETE("/:id", middleware.RequirePermission(permissionChecker, "role", "delete"), managementHandler.DeleteRole)
	roles.GET("/:id/permissions", middleware.RequirePermission(permissionChecker, "permission", "read"), managementHandler.GetRolePermissions)
	roles.PUT("/:id/permissions", middleware.RequirePermission(permissionChecker, "permission", "assign"), managementHandler.AssignPermissions)
	roles.DELETE("/:id/permissions", middleware.RequirePermission(permissionChecker, "permission", "assign"), managementHandler.RemovePermissions)

	protected.GET("/tenant", middleware.RequirePermission(permissionChecker, "tenant", "read"), func(c *gin.Context) {
		item, err := managementRepo.GetTenant(c.Request.Context(), tenantIDFromContext(c))
		if err != nil {
			respondManagementError(c, err)
			return
		}
		response.Success(c, http.StatusOK, "Tenant retrieved", item)
	})
	protected.PUT("/tenant", middleware.RequirePermission(permissionChecker, "tenant", "update"), func(c *gin.Context) {
		var req management.TenantRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			response.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid tenant request")
			return
		}
		item, err := managementRepo.UpdateTenant(c.Request.Context(), c.GetString(middleware.UserIDKey), tenantIDFromContext(c), req)
		if err != nil {
			respondManagementError(c, err)
			return
		}
		response.Success(c, http.StatusOK, "Tenant updated", item)
	})
	protected.GET("/permissions", middleware.RequirePermission(permissionChecker, "permission", "read"), managementHandler.ListPermissions)
	protected.GET("/permissions/me", middleware.RequirePermission(permissionChecker, "permission", "read"), managementHandler.EffectivePermissions)
	protected.GET("/audit", middleware.RequirePermission(permissionChecker, "audit", "read"), managementHandler.ListAudit)

	log.Printf("Server started on port %s", cfg.AppPort)

	server := &http.Server{
		Addr:              ":" + cfg.AppPort,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- server.ListenAndServe()
	}()
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)
	select {
	case err := <-serverErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-quit:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	log.Println("Shutting down server")
	return server.Shutdown(shutdownCtx)
}
