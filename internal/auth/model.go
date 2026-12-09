package auth

import "time"

type LoginRequest struct {
	Email      string `json:"email" binding:"required,email,max=255"`
	Password   string `json:"password" binding:"required,max=72"`
	TenantCode string `json:"tenant_code" binding:"required,max=50"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required,max=4096"`
}

type LoginUser struct {
	ID           string
	TenantID     string
	TenantCode   string
	Email        string
	FirstName    string
	LastName     string
	PasswordHash string
}

type UserResponse struct {
	ID         string `json:"id"`
	TenantID   string `json:"tenant_id"`
	TenantCode string `json:"tenant_code"`
	Email      string `json:"email"`
	FirstName  string `json:"first_name"`
	LastName   string `json:"last_name"`
}

type TokenResponse struct {
	AccessToken  string       `json:"access_token"`
	RefreshToken string       `json:"refresh_token"`
	TokenType    string       `json:"token_type"`
	ExpiresIn    int64        `json:"expires_in"`
	User         UserResponse `json:"user"`
}

type RefreshSession struct {
	ID        string
	TenantID  string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	RevokedAt *time.Time
}
