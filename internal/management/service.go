package management

import (
	"context"

	"golang.org/x/crypto/bcrypt"
)

type Service struct{ repo *Repository }

func NewService(repo *Repository) *Service { return &Service{repo: repo} }

func (s *Service) CreateTenant(ctx context.Context, actorID string, req TenantOnboardingRequest) (map[string]any, error) {
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.AdminPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	return s.repo.CreateTenantWithAdmin(ctx, actorID, req, string(passwordHash))
}

func (s *Service) CreateUser(ctx context.Context, tenantID, actorID string, req UserRequest) (map[string]any, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	return s.repo.CreateUser(ctx, tenantID, actorID, string(hash), req)
}
