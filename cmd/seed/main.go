package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"multi-tenant-user-management/internal/config"
	"multi-tenant-user-management/internal/database"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer cancel()

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	if cfg.AppEnv != "development" {
		return fmt.Errorf("seeding is allowed only in development")
	}

	password := os.Getenv("SEED_PASSWORD")

	if len(password) < 12 || len(password) > 72 {
		return fmt.Errorf("SEED_PASSWORD must contain 12 to 72 bytes")
	}

	db, err := database.NewPostgres(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	passwordHash, err := bcrypt.GenerateFromPassword(
		[]byte(password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return err
	}

	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	tenants := []struct {
		Name  string
		Code  string
		Email string
	}{
		{
			Name:  "Organization Alpha",
			Code:  "ALPHA",
			Email: "admin@alpha.example",
		},
		{
			Name:  "Organization Beta",
			Code:  "BETA",
			Email: "admin@beta.example",
		},
	}

	for _, tenant := range tenants {

		var tenantID string

		err = tx.QueryRow(ctx, `
			INSERT INTO tenants (name, code)
			VALUES ($1, $2)
			ON CONFLICT (code)
			DO UPDATE SET name = EXCLUDED.name
			RETURNING id
		`, tenant.Name, tenant.Code).Scan(&tenantID)

		if err != nil {
			return err
		}

		var userID string

		err = tx.QueryRow(ctx, `
			INSERT INTO users (
				email,
				password_hash,
				first_name,
				last_name
			)
			VALUES ($1, $2, 'Demo', 'Admin')
			ON CONFLICT (LOWER(email))
			DO UPDATE SET email = EXCLUDED.email
			RETURNING id
		`, tenant.Email, string(passwordHash)).Scan(&userID)

		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO tenant_users (
				tenant_id,
				user_id,
				first_name,
				last_name
			)
			VALUES ($1, $2, 'Demo', 'Admin')
			ON CONFLICT(tenant_id, user_id) DO UPDATE
			SET deleted_at=NULL, status='active',
				first_name=EXCLUDED.first_name, last_name=EXCLUDED.last_name
		`, tenantID, userID)

		if err != nil {
			return err
		}

		var roleID string

		err = tx.QueryRow(ctx, `
			INSERT INTO roles (
				tenant_id,
				name,
				description,
				is_tenant_admin
			)
			VALUES ($1, 'Admin', 'Tenant administrator', TRUE)
			ON CONFLICT (tenant_id, LOWER(name))
			WHERE deleted_at IS NULL
			DO UPDATE SET description = EXCLUDED.description,
				is_tenant_admin = TRUE
			RETURNING id
		`, tenantID).Scan(&roleID)

		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO user_roles (
				tenant_id,
				user_id,
				role_id
			)
			VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING
		`, tenantID, userID, roleID)

		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO role_permissions (
				tenant_id,
				role_id,
				permission_id
			)
			SELECT $1, $2, id
			FROM permissions
			ON CONFLICT DO NOTHING
		`, tenantID, roleID)

		if err != nil {
			return err
		}

		log.Printf("Tenant seeded: %s", tenant.Code)
	}

	// Create membership in multiple tenants.
	_, err = tx.Exec(ctx, `
		INSERT INTO tenant_users (
			tenant_id,
			user_id
		)
		SELECT t.id, u.id
		FROM tenants t
		CROSS JOIN users u
		WHERE t.code = 'BETA'
		AND u.email = 'admin@alpha.example'
		ON CONFLICT DO NOTHING
	`)

	if err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}

	log.Println("Demo tenants and users seeded successfully")

	return nil
}
