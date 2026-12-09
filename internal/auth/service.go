package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"multi-tenant-user-management/pkg/token"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

var ErrInvalidCredentials = errors.New(
	"invalid email, password or tenant",
)

type AuthRepository interface {
	FindLoginUser(
		ctx context.Context,
		email string,
		tenantCode string,
	) (*LoginUser, error)

	SaveLogin(
		ctx context.Context,
		tenantID string,
		userID string,
		tokenHash string,
		expiresAt time.Time,
	) error

	// Rotate existing refresh token.
	RotateRefreshToken(
		ctx context.Context,
		tenantID string,
		userID string,
		oldHash string,
		newHash string,
		expiresAt time.Time,
	) (*UserResponse, error)

	// Revoke refresh token during logout.
	RevokeRefreshToken(
		ctx context.Context,
		tenantID string,
		userID string,
		tokenHash string,
	) error
}

type Service struct {
	repository    AuthRepository
	tokenManager  *token.Manager
	accessExpiry  time.Duration
	refreshExpiry time.Duration
	dummyHash     []byte
}

func NewService(
	repository AuthRepository,
	tokenManager *token.Manager,
	accessExpiry time.Duration,
	refreshExpiry time.Duration,
) (*Service, error) {

	dummyHash, err := bcrypt.GenerateFromPassword(
		[]byte("dummy-password-not-used-for-login"),
		bcrypt.DefaultCost,
	)

	if err != nil {
		return nil, err
	}

	return &Service{
		repository:    repository,
		tokenManager:  tokenManager,
		accessExpiry:  accessExpiry,
		refreshExpiry: refreshExpiry,
		dummyHash:     dummyHash,
	}, nil
}

func (s *Service) Login(
	ctx context.Context,
	request LoginRequest,
) (*TokenResponse, error) {

	if len(request.Password) > 72 {
		return nil, ErrInvalidCredentials
	}

	user, err := s.repository.FindLoginUser(
		ctx,
		strings.TrimSpace(request.Email),
		strings.ToUpper(strings.TrimSpace(request.TenantCode)),
	)

	if errors.Is(err, pgx.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(
			s.dummyHash,
			[]byte(request.Password),
		)

		return nil, ErrInvalidCredentials
	}

	if err != nil {
		return nil, err
	}

	err = bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash),
		[]byte(request.Password),
	)

	if err != nil {
		return nil, ErrInvalidCredentials
	}

	accessToken, err := s.tokenManager.GenerateAccessToken(
		user.ID,
		user.TenantID,
	)

	if err != nil {
		return nil, err
	}

	refreshToken, err := s.tokenManager.GenerateRefreshToken(
		user.ID,
		user.TenantID,
	)

	if err != nil {
		return nil, err
	}

	hash := sha256.Sum256([]byte(refreshToken))

	err = s.repository.SaveLogin(
		ctx,
		user.TenantID,
		user.ID,
		hex.EncodeToString(hash[:]),
		time.Now().Add(s.refreshExpiry),
	)

	if err != nil {
		return nil, err
	}

	return &TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessExpiry.Seconds()),
		User: UserResponse{
			ID:         user.ID,
			TenantID:   user.TenantID,
			TenantCode: user.TenantCode,
			Email:      user.Email,
			FirstName:  user.FirstName,
			LastName:   user.LastName,
		},
	}, nil
}
