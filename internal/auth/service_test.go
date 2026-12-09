package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"multi-tenant-user-management/pkg/token"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

type fakeAuthRepository struct {
	user         *LoginUser
	savedHash    string
	activeHash   string
	usedHashes   map[string]bool
	userResponse UserResponse
}

func (f *fakeAuthRepository) FindLoginUser(context.Context, string, string) (*LoginUser, error) {
	if f.user == nil {
		return nil, pgx.ErrNoRows
	}
	return f.user, nil
}

func (f *fakeAuthRepository) SaveLogin(_ context.Context, _, _, hash string, _ time.Time) error {
	f.savedHash, f.activeHash = hash, hash
	f.usedHashes = make(map[string]bool)
	return nil
}

func (f *fakeAuthRepository) RotateRefreshToken(_ context.Context, _, _, oldHash, newHash string, _ time.Time) (*UserResponse, error) {
	if oldHash == "" || oldHash != f.activeHash {
		if f.usedHashes[oldHash] {
			f.activeHash = ""
		}
		return nil, ErrInvalidSession
	}
	f.usedHashes[oldHash] = true
	f.activeHash = newHash
	return &f.userResponse, nil
}

func (f *fakeAuthRepository) RevokeRefreshToken(_ context.Context, _, _, hash string) error {
	if hash == "" || hash != f.activeHash {
		return ErrInvalidSession
	}
	f.activeHash = ""
	return nil
}

func TestServiceLoginAndTokenLifecycle(t *testing.T) {
	password := "a-password-long-enough"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	user := &LoginUser{
		ID: "0ed940e6-fbec-4be6-933c-e21fcd632000", TenantID: "8a379ff0-4777-4a2d-b267-870f03516fa0",
		TenantCode: "ACME", Email: "person@example.test", FirstName: "Person", LastName: "Example", PasswordHash: string(hash),
	}
	repository := &fakeAuthRepository{
		user:         user,
		userResponse: UserResponse{ID: user.ID, TenantID: user.TenantID, TenantCode: user.TenantCode, Email: user.Email},
	}
	manager := token.NewManager("unit-test-signing-secret-must-be-at-least-32-bytes", time.Minute, time.Hour)
	service, err := NewService(repository, manager, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	login, err := service.Login(context.Background(), LoginRequest{Email: user.Email, Password: password, TenantCode: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if len(repository.savedHash) != 64 || repository.savedHash == login.RefreshToken {
		t.Fatal("refresh token should be stored only as a SHA-256 hash")
	}
	if _, err := manager.Validate(login.AccessToken, token.AccessToken); err != nil {
		t.Fatalf("access token invalid: %v", err)
	}
	if _, err := manager.Validate(login.RefreshToken, token.RefreshToken); err != nil {
		t.Fatalf("refresh token invalid: %v", err)
	}

	refreshed, err := service.Refresh(context.Background(), RefreshRequest{RefreshToken: login.RefreshToken})
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.RefreshToken == login.RefreshToken {
		t.Fatal("refresh token was not rotated")
	}
	if _, err := service.Refresh(context.Background(), RefreshRequest{RefreshToken: login.RefreshToken}); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("reused refresh token should be rejected, got %v", err)
	}
	if err := service.Logout(context.Background(), RefreshRequest{RefreshToken: refreshed.RefreshToken}); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("refresh reuse should revoke the active token family, got %v", err)
	}

	login, err = service.Login(context.Background(), LoginRequest{Email: user.Email, Password: password, TenantCode: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Logout(context.Background(), RefreshRequest{RefreshToken: login.RefreshToken}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Refresh(context.Background(), RefreshRequest{RefreshToken: login.RefreshToken}); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("logged-out token should be rejected, got %v", err)
	}
}

func TestServiceLoginRejectsInvalidCredentials(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	repository := &fakeAuthRepository{user: &LoginUser{PasswordHash: string(hash)}}
	service, err := NewService(repository, token.NewManager("unit-test-signing-secret-must-be-at-least-32-bytes", time.Minute, time.Hour), time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []LoginRequest{
		{Email: "person@example.test", Password: "incorrect-password", TenantCode: "ACME"},
		{Email: "person@example.test", Password: string(make([]byte, 73)), TenantCode: "ACME"},
	} {
		if _, err := service.Login(context.Background(), request); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected invalid credentials, got %v", err)
		}
	}
	repository.user = nil
	if _, err := service.Login(context.Background(), LoginRequest{Email: "missing@example.test", Password: "incorrect-password", TenantCode: "ACME"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user should be rejected, got %v", err)
	}
}
