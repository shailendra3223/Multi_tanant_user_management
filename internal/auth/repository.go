package auth

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) FindLoginUser(
	ctx context.Context,
	email string,
	tenantCode string,
) (*LoginUser, error) {

	var user LoginUser

	err := r.db.QueryRow(ctx, `
		SELECT
			u.id,
			t.id,
			t.code,
			u.email,
			COALESCE(tu.first_name, u.first_name),
			COALESCE(tu.last_name, u.last_name),
			u.password_hash
		FROM users u
		INNER JOIN tenant_users tu
			ON tu.user_id = u.id
		INNER JOIN tenants t
			ON t.id = tu.tenant_id
		WHERE LOWER(u.email) = LOWER($1)
			AND t.code = $2
			AND u.deleted_at IS NULL
			AND tu.deleted_at IS NULL
			AND tu.status = 'active'
			AND t.status = 'active'
	`, email, tenantCode).Scan(
		&user.ID,
		&user.TenantID,
		&user.TenantCode,
		&user.Email,
		&user.FirstName,
		&user.LastName,
		&user.PasswordHash,
	)

	if err != nil {
		return nil, err
	}

	return &user, nil
}

func (r *Repository) SaveLogin(
	ctx context.Context,
	tenantID string,
	userID string,
	tokenHash string,
	expiresAt time.Time,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `
		INSERT INTO refresh_tokens (
			tenant_id,
			user_id,
			token_hash,
			expires_at
		)
		VALUES ($1, $2, $3, $4)
	`, tenantID, userID, tokenHash, expiresAt)

	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			tenant_id,
			actor_id,
			action,
			target_type,
			target_id
		)
		VALUES ($1, $2, 'auth:login', 'user', $2)
	`, tenantID, userID)

	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (r *Repository) IsActiveMember(
	ctx context.Context,
	tenantID string,
	userID string,
) (bool, error) {

	var active bool

	err := r.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM tenant_users tu
			JOIN tenants t ON t.id = tu.tenant_id
			JOIN users u ON u.id = tu.user_id
			WHERE tu.tenant_id = $1
				AND tu.user_id = $2
				AND tu.deleted_at IS NULL
				AND u.deleted_at IS NULL
				AND tu.status = 'active'
				AND t.status = 'active'
		)
	`, tenantID, userID).Scan(&active)

	return active, err
}
