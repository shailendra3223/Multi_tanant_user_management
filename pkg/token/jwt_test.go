package token

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAccessTokenRoundTrip(t *testing.T) {
	manager := NewManager("a_very_secure_test_secret_that_is_long", 15*time.Minute, 24*time.Hour)
	userID := uuid.NewString()
	tenantID := uuid.NewString()
	tokenString, err := manager.GenerateAccessToken(userID, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.Validate(tokenString, AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != userID || claims.TenantID != tenantID {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestWrongTokenTypeRejected(t *testing.T) {
	manager := NewManager("a_very_secure_test_secret_that_is_long", 15*time.Minute, 24*time.Hour)
	refresh, err := manager.GenerateRefreshToken(uuid.NewString(), uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Validate(refresh, AccessToken); err == nil {
		t.Fatal("expected wrong token type rejection")
	}
}

func TestPlatformTokenScope(t *testing.T) {
	manager := NewManager("a_very_secure_test_secret_that_is_long", time.Minute, time.Hour)
	userID := uuid.NewString()
	tokenString, err := manager.GeneratePlatformAccessToken(userID)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.Validate(tokenString, PlatformToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != userID || claims.TenantID != "" {
		t.Fatalf("unexpected platform token claims: %+v", claims)
	}
	if _, err := manager.Validate(tokenString, AccessToken); err == nil {
		t.Fatal("platform token must not be accepted as tenant access token")
	}
}
