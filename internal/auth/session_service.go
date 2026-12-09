package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"multi-tenant-user-management/pkg/token"
)

func hashToken(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func (s *Service) Refresh(
	ctx context.Context,
	request RefreshRequest,
) (*TokenResponse, error) {

	claims, err := s.tokenManager.Validate(
		request.RefreshToken,
		token.RefreshToken,
	)

	if err != nil {
		return nil, ErrInvalidSession
	}

	accessToken, err := s.tokenManager.GenerateAccessToken(
		claims.Subject,
		claims.TenantID,
	)

	if err != nil {
		return nil, err
	}

	refreshToken, err := s.tokenManager.GenerateRefreshToken(
		claims.Subject,
		claims.TenantID,
	)

	if err != nil {
		return nil, err
	}

	newClaims, err := s.tokenManager.Validate(
		refreshToken,
		token.RefreshToken,
	)

	if err != nil {
		return nil, err
	}

	user, err := s.repository.RotateRefreshToken(
		ctx,
		claims.TenantID,
		claims.Subject,
		hashToken(request.RefreshToken),
		hashToken(refreshToken),
		newClaims.ExpiresAt.Time,
	)

	if err != nil {
		return nil, err
	}

	return &TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessExpiry.Seconds()),
		User:         *user,
	}, nil
}

func (s *Service) Logout(
	ctx context.Context,
	request RefreshRequest,
) error {

	claims, err := s.tokenManager.Validate(
		request.RefreshToken,
		token.RefreshToken,
	)

	if err != nil {
		return ErrInvalidSession
	}

	return s.repository.RevokeRefreshToken(
		ctx,
		claims.TenantID,
		claims.Subject,
		hashToken(request.RefreshToken),
	)
}
