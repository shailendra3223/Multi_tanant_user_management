package token

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	AccessToken   = "access"
	RefreshToken  = "refresh"
	PlatformToken = "platform_access"
	Issuer        = "tenant-management"
	Audience      = "tenant-management-api"
)

type Claims struct {
	TenantID  string `json:"tenant_id"`
	TokenType string `json:"token_type"`

	jwt.RegisteredClaims
}

type Manager struct {
	secret        []byte
	accessExpiry  time.Duration
	refreshExpiry time.Duration
}

func NewManager(
	secret string,
	accessExpiry time.Duration,
	refreshExpiry time.Duration,
) *Manager {
	return &Manager{
		secret:        []byte(secret),
		accessExpiry:  accessExpiry,
		refreshExpiry: refreshExpiry,
	}
}

func (m *Manager) GenerateAccessToken(
	userID string,
	tenantID string,
) (string, error) {
	return m.generate(
		userID,
		tenantID,
		AccessToken,
		m.accessExpiry,
	)
}

func (m *Manager) GenerateRefreshToken(
	userID string,
	tenantID string,
) (string, error) {
	return m.generate(
		userID,
		tenantID,
		RefreshToken,
		m.refreshExpiry,
	)
}

func (m *Manager) GeneratePlatformAccessToken(userID string) (string, error) {
	return m.generate(userID, "", PlatformToken, m.accessExpiry)
}

func (m *Manager) generate(
	userID string,
	tenantID string,
	tokenType string,
	expiry time.Duration,
) (string, error) {

	now := time.Now()

	claims := Claims{
		TenantID:  tenantID,
		TokenType: tokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Subject:   userID,
			Issuer:    Issuer,
			Audience:  jwt.ClaimStrings{Audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(expiry)),
		},
	}

	jwtToken := jwt.NewWithClaims(
		jwt.SigningMethodHS256,
		claims,
	)

	return jwtToken.SignedString(m.secret)
}

func (m *Manager) Validate(
	tokenString string,
	expectedType string,
) (*Claims, error) {

	claims := &Claims{}

	parsedToken, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(t *jwt.Token) (any, error) {
			return m.secret, nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithIssuer(Issuer),
		jwt.WithAudience(Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)

	if err != nil {
		return nil, err
	}

	if !parsedToken.Valid {
		return nil, errors.New("invalid token")
	}

	if claims.TokenType != expectedType {
		return nil, errors.New("invalid token type")
	}

	if _, err := uuid.Parse(claims.Subject); err != nil {
		return nil, errors.New("invalid user ID")
	}

	if expectedType == PlatformToken {
		if claims.TenantID != "" {
			return nil, errors.New("platform token must not contain tenant ID")
		}
	} else if _, err := uuid.Parse(claims.TenantID); err != nil {
		return nil, errors.New("invalid tenant ID")
	}

	if claims.ID == "" {
		return nil, errors.New("missing token ID")
	}

	return claims, nil
}
