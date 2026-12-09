package config

import "testing"

func TestLoadRejectsPlaceholderSigningSecrets(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://user:pass@localhost/example")
	t.Setenv("JWT_SECRET", "replace_with_a_random_secret_at_least_32_bytes")
	if _, err := Load(); err == nil {
		t.Fatal("expected placeholder JWT secret to be rejected")
	}
}

func TestLoadRequiresDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("JWT_SECRET", "a-valid-test-signing-secret-with-at-least-32-bytes")
	if _, err := Load(); err == nil {
		t.Fatal("expected missing database URL to be rejected")
	}
}
