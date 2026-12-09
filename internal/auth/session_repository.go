package auth

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrInvalidSession = errors.New(
	"invalid, expired or revoked refresh session",
)

func (r *Repository) RotateRefreshToken(
	ctx context.Context,
	tenantID string,
	userID string,
	oldHash string,
	newHash string,
	expiresAt time.Time,
) (*UserResponse, error) {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var sessionID string
	var familyID string
	var user UserResponse

	err = tx.QueryRow(ctx, `
		SELECT
			rt.id,
			rt.family_id::text,
			u.id,
			t.id,
			t.code,
			u.email,
			COALESCE(tu.first_name, u.first_name),
			COALESCE(tu.last_name, u.last_name)
		FROM refresh_tokens rt
		JOIN tenant_users tu
			ON tu.tenant_id = rt.tenant_id
			AND tu.user_id = rt.user_id
		JOIN users u ON u.id = tu.user_id
		JOIN tenants t ON t.id = tu.tenant_id
		WHERE rt.token_hash = $1
			AND rt.tenant_id = $2
			AND rt.user_id = $3
			AND rt.revoked_at IS NULL
			AND rt.expires_at > NOW()
			AND tu.deleted_at IS NULL
			AND u.deleted_at IS NULL
			AND tu.status = 'active'
			AND t.status = 'active'
		FOR UPDATE OF rt
	`, oldHash, tenantID, userID).Scan(
		&sessionID,
		&familyID,
		&user.ID,
		&user.TenantID,
		&user.TenantCode,
		&user.Email,
		&user.FirstName,
		&user.LastName,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		var revokedFamilyID string
		reuseErr := tx.QueryRow(ctx, `
			SELECT family_id::text
			FROM refresh_tokens
			WHERE token_hash=$1 AND tenant_id=$2 AND user_id=$3
			  AND revoked_at IS NOT NULL
			FOR UPDATE
		`, oldHash, tenantID, userID).Scan(&revokedFamilyID)
		if reuseErr == nil {
			if _, err = tx.Exec(ctx, `
				UPDATE refresh_tokens
				SET revoked_at=COALESCE(revoked_at, NOW())
				WHERE family_id=$1
			`, revokedFamilyID); err != nil {
				return nil, err
			}
			if _, err = tx.Exec(ctx, `
				INSERT INTO audit_logs(tenant_id, actor_id, action, target_type, target_id, metadata)
				VALUES($1, $2, 'auth:refresh_reuse', 'user', $2, '{}'::jsonb)
			`, tenantID, userID); err != nil {
				return nil, err
			}
			if err = tx.Commit(ctx); err != nil {
				return nil, err
			}
			return nil, ErrInvalidSession
		}
		if !errors.Is(reuseErr, pgx.ErrNoRows) {
			return nil, reuseErr
		}
		return nil, ErrInvalidSession
	}

	if err != nil {
		return nil, err
	}

	// Revoke old refresh token.
	_, err = tx.Exec(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE id = $1
	`, sessionID)

	if err != nil {
		return nil, err
	}

	// Store new refresh token.
	_, err = tx.Exec(ctx, `
		INSERT INTO refresh_tokens (
			tenant_id,
			user_id,
			family_id,
			token_hash,
			expires_at
		)
		VALUES ($1, $2, $3, $4, $5)
	`, tenantID, userID, familyID, newHash, expiresAt)

	if err != nil {
		return nil, err
	}

	// Record audit log.
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			tenant_id,
			actor_id,
			action,
			target_type,
			target_id,
			metadata
		)
		VALUES ($1, $2, 'auth:refresh', 'user', $2, '{}'::jsonb)
	`, tenantID, userID)

	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &user, nil
}

func (r *Repository) RevokeRefreshToken(
	ctx context.Context,
	tenantID string,
	userID string,
	tokenHash string,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var familyID string
	if err = tx.QueryRow(ctx, `
		SELECT family_id::text FROM refresh_tokens
		WHERE token_hash=$1 AND tenant_id=$2 AND user_id=$3
		  AND revoked_at IS NULL
		FOR UPDATE
	`, tokenHash, tenantID, userID).Scan(&familyID); errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidSession
	} else if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at=NOW()
		WHERE family_id=$1 AND revoked_at IS NULL
	`, familyID); err != nil {
		return err
	}

	// Record logout audit log.
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			tenant_id,
			actor_id,
			action,
			target_type,
			target_id,
			metadata
		)
		VALUES ($1, $2, 'auth:logout', 'user', $2, '{}'::jsonb)
	`, tenantID, userID)

	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}
