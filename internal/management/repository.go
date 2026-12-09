package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrForbidden = errors.New("forbidden")
)

type Repository struct{ db *pgxpool.Pool }

func NewRepository(db *pgxpool.Pool) *Repository { return &Repository{db: db} }

func (r *Repository) CreateTenantWithAdmin(ctx context.Context, actorID string, req TenantOnboardingRequest, passwordHash string) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var tenantID string
	err = tx.QueryRow(ctx, `
		INSERT INTO tenants(name, code)
		VALUES($1, $2)
		RETURNING id
	`, req.Name, strings.ToUpper(strings.TrimSpace(req.Code))).Scan(&tenantID)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}

	var adminID string
	err = tx.QueryRow(ctx, `
		INSERT INTO users(email, password_hash, first_name, last_name)
		VALUES($1, $2, $3, $4)
		ON CONFLICT (LOWER(email)) DO NOTHING
		RETURNING id
	`, strings.ToLower(strings.TrimSpace(req.AdminEmail)), passwordHash, req.AdminFirstName, req.AdminLastName).Scan(&adminID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `
			SELECT id FROM users
			WHERE LOWER(email)=LOWER($1) AND deleted_at IS NULL
			FOR UPDATE
		`, strings.TrimSpace(req.AdminEmail)).Scan(&adminID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrConflict
		}
	}
	if err != nil {
		return nil, err
	}

	if _, err = tx.Exec(ctx, `
		INSERT INTO tenant_users(tenant_id, user_id, status, first_name, last_name)
		VALUES($1, $2, 'active', $3, $4)
		ON CONFLICT(tenant_id, user_id) DO UPDATE
		SET deleted_at=NULL, status='active',
		    first_name=EXCLUDED.first_name, last_name=EXCLUDED.last_name,
		    updated_at=NOW()
	`, tenantID, adminID, req.AdminFirstName, req.AdminLastName); err != nil {
		return nil, err
	}

	var roleID string
	if err = tx.QueryRow(ctx, `
		INSERT INTO roles(tenant_id, name, description, is_tenant_admin)
		VALUES($1, 'Admin', 'Tenant administrator', TRUE)
		RETURNING id
	`, tenantID).Scan(&roleID); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO user_roles(tenant_id, user_id, role_id)
		VALUES($1, $2, $3)
	`, tenantID, adminID, roleID); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO role_permissions(tenant_id, role_id, permission_id)
		SELECT $1, $2, id FROM permissions
		ON CONFLICT DO NOTHING
	`, tenantID, roleID); err != nil {
		return nil, err
	}

	metadata, err := json.Marshal(map[string]string{"admin_user_id": adminID})
	if err != nil {
		return nil, fmt.Errorf("marshal tenant onboarding audit metadata: %w", err)
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO audit_logs(tenant_id, actor_id, action, target_type, target_id, metadata)
		VALUES($1, NULLIF($2, '')::uuid, 'tenant:create', 'tenant', $1, $3::jsonb)
	`, tenantID, actorID, string(metadata)); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO audit_logs(tenant_id, actor_id, action, target_type, target_id, metadata)
		VALUES($1, NULLIF($2, '')::uuid, 'membership:create', 'membership', $3, '{}'::jsonb)
	`, tenantID, actorID, adminID); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetTenant(ctx, tenantID)
}

func lockTenantForAdminChange(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var lockedID string
	err := tx.QueryRow(ctx, `SELECT id FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (r *Repository) CreateTenant(ctx context.Context, actorID string, req TenantRequest) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES($1,$2) RETURNING id`, req.Name, strings.ToUpper(strings.TrimSpace(req.Code))).Scan(&id)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES($1,$2,'tenant:create','tenant',$1,'{}')`, id, actorID)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetTenant(ctx, id)
}

func (r *Repository) GetTenant(ctx context.Context, id string) (map[string]any, error) {
	var tenant map[string]any
	var tid, name, code, status string
	var created, updated time.Time
	err := r.db.QueryRow(ctx, `SELECT id,name,code,status,created_at,updated_at FROM tenants WHERE id=$1`, id).Scan(&tid, &name, &code, &status, &created, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	tenant = map[string]any{"id": tid, "name": name, "code": code, "status": status, "created_at": created, "updated_at": updated}
	return tenant, nil
}

func (r *Repository) ListTenants(ctx context.Context, page, limit int, search string) ([]map[string]any, int, error) {
	offset := (page - 1) * limit
	where := ``
	args := []any{limit, offset}
	search = strings.TrimSpace(search)
	if search != `` {
		where = ` WHERE name ILIKE $3 OR code ILIKE $3`
		args = append(args, "%"+strings.TrimSpace(search)+"%")
	}
	var total int
	if search == "" {
		err := r.db.QueryRow(ctx, `SELECT COUNT(*) FROM tenants`).Scan(&total)
		if err != nil {
			return nil, 0, err
		}
	} else {
		countWhere := ` WHERE name ILIKE $1 OR code ILIKE $1`
		err := r.db.QueryRow(ctx, `SELECT COUNT(*) FROM tenants`+countWhere, args[2]).Scan(&total)
		if err != nil {
			return nil, 0, err
		}
	}
	query := `SELECT id,name,code,status,created_at,updated_at FROM tenants` + where + ` ORDER BY created_at DESC LIMIT $1 OFFSET $2`
	var rows pgx.Rows
	var err error
	if search == "" {
		rows, err = r.db.Query(ctx, query, limit, offset)
	} else {
		rows, err = r.db.Query(ctx, query, limit, offset, args[2])
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, code, status string
		var created, updated time.Time
		if err := rows.Scan(&id, &name, &code, &status, &created, &updated); err != nil {
			return nil, 0, err
		}
		items = append(items, map[string]any{"id": id, "name": name, "code": code, "status": status, "created_at": created, "updated_at": updated})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (r *Repository) UpdateTenant(ctx context.Context, actorID, id string, req TenantRequest) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	result, err := tx.Exec(ctx, `UPDATE tenants SET name=$1,code=$2,updated_at=NOW() WHERE id=$3`, req.Name, strings.ToUpper(strings.TrimSpace(req.Code)), id)
	if err != nil {
		if isUnique(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if result.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES($1,$2,'tenant:update','tenant',$1,'{}')`, id, actorID)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetTenant(ctx, id)
}

func (r *Repository) SetTenantStatus(ctx context.Context, actorID, id, status string) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	result, err := tx.Exec(ctx, `UPDATE tenants SET status=$1,updated_at=NOW() WHERE id=$2`, status, id)
	if err != nil {
		return nil, err
	}
	if result.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	action := "tenant:suspend"
	if status == "active" {
		action = "tenant:activate"
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES($1,$2,$3,'tenant',$1,'{}')`, id, actorID, action)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetTenant(ctx, id)
}

func isUnique(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "23505") || strings.Contains(err.Error(), "duplicate key"))
}

func (r *Repository) Audit(ctx context.Context, tx pgx.Tx, tenantID, actorID, action, targetType, targetID string, metadata map[string]any) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	encodedMetadata, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES($1,NULLIF($2,'')::uuid,$3,$4,NULLIF($5,'')::uuid,$6::jsonb)`, tenantID, actorID, action, targetType, targetID, string(encodedMetadata))
	return err
}

func (r *Repository) ValidateUUID(id string) error {
	if id == "" {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) Ping(ctx context.Context) error { return r.db.Ping(ctx) }

func (r *Repository) ListUsers(ctx context.Context, tenantID string, page, limit int, search string) ([]map[string]any, int, error) {
	offset := (page - 1) * limit
	where := ` WHERE tu.tenant_id=$1 AND tu.deleted_at IS NULL AND u.deleted_at IS NULL`
	args := []any{tenantID}
	if strings.TrimSpace(search) != "" {
		where += ` AND (COALESCE(tu.first_name,u.first_name) ILIKE $2 OR COALESCE(tu.last_name,u.last_name) ILIKE $2 OR u.email ILIKE $2)`
		args = append(args, "%"+strings.TrimSpace(search)+"%")
	}
	countQuery := `SELECT COUNT(*) FROM tenant_users tu JOIN users u ON u.id=tu.user_id` + where
	var total int
	var err error
	err = r.db.QueryRow(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}
	query := `SELECT u.id,u.email,COALESCE(tu.first_name,u.first_name),COALESCE(tu.last_name,u.last_name),tu.status,u.created_at,u.updated_at FROM tenant_users tu JOIN users u ON u.id=tu.user_id` + where + ` ORDER BY u.created_at DESC LIMIT $` + fmt.Sprintf("%d", len(args)+1) + ` OFFSET $` + fmt.Sprintf("%d", len(args)+2)
	args = append(args, limit, offset)
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, email, first, last, status string
		var created, updated time.Time
		if err := rows.Scan(&id, &email, &first, &last, &status, &created, &updated); err != nil {
			return nil, 0, err
		}
		items = append(items, map[string]any{"id": id, "email": email, "first_name": first, "last_name": last, "membership_status": status, "created_at": created, "updated_at": updated})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (r *Repository) CreateUser(ctx context.Context, tenantID, actorID, passwordHash string, req UserRequest) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var userID string
	err = tx.QueryRow(ctx, `INSERT INTO users(email,password_hash,first_name,last_name) VALUES($1,$2,$3,$4) ON CONFLICT (LOWER(email)) DO NOTHING RETURNING id`, strings.ToLower(strings.TrimSpace(req.Email)), passwordHash, req.FirstName, req.LastName).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT id FROM users WHERE LOWER(email)=LOWER($1) AND deleted_at IS NULL`, strings.TrimSpace(req.Email)).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrConflict
		}
	}
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id,status,first_name,last_name) VALUES($1,$2,'active',$3,$4) ON CONFLICT(tenant_id,user_id) DO UPDATE SET deleted_at=NULL,status='active',first_name=EXCLUDED.first_name,last_name=EXCLUDED.last_name,updated_at=NOW()`, tenantID, userID, req.FirstName, req.LastName)
	if err != nil {
		return nil, err
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "user:create", "user", userID, map[string]any{"email": strings.ToLower(strings.TrimSpace(req.Email))}); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetUser(ctx, tenantID, userID)
}

func (r *Repository) GetUser(ctx context.Context, tenantID, userID string) (map[string]any, error) {
	var id, email, first, last, status string
	var created, updated time.Time
	err := r.db.QueryRow(ctx, `SELECT u.id,u.email,COALESCE(tu.first_name,u.first_name),COALESCE(tu.last_name,u.last_name),tu.status,u.created_at,u.updated_at FROM tenant_users tu JOIN users u ON u.id=tu.user_id WHERE tu.tenant_id=$1 AND u.id=$2 AND tu.deleted_at IS NULL AND u.deleted_at IS NULL`, tenantID, userID).Scan(&id, &email, &first, &last, &status, &created, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "email": email, "first_name": first, "last_name": last, "membership_status": status, "created_at": created, "updated_at": updated}, nil
}

func (r *Repository) UpdateUser(ctx context.Context, tenantID, actorID, userID string, req UserUpdateRequest) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var exists bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL)`, tenantID, userID).Scan(&exists)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	_, err = tx.Exec(ctx, `UPDATE tenant_users SET first_name=$1,last_name=$2,updated_at=NOW() WHERE tenant_id=$3 AND user_id=$4 AND deleted_at IS NULL`, req.FirstName, req.LastName, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "user:update", "user", userID, nil); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetUser(ctx, tenantID, userID)
}

func (r *Repository) DeleteUserMembership(ctx context.Context, tenantID, actorID, userID string) error {
	if actorID == userID {
		return ErrForbidden
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = lockTenantForAdminChange(ctx, tx, tenantID); err != nil {
		return err
	}
	var lastAdmin bool
	if err = tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM user_roles ur
			JOIN roles r ON r.tenant_id=ur.tenant_id AND r.id=ur.role_id
			JOIN tenant_users tu ON tu.tenant_id=ur.tenant_id AND tu.user_id=ur.user_id
			WHERE ur.tenant_id=$1 AND ur.user_id=$2
			  AND r.is_tenant_admin AND r.deleted_at IS NULL
			  AND tu.status='active' AND tu.deleted_at IS NULL
			  AND (
				SELECT COUNT(DISTINCT admin_ur.user_id)
				FROM user_roles admin_ur
				JOIN roles admin_role ON admin_role.tenant_id=admin_ur.tenant_id AND admin_role.id=admin_ur.role_id
				JOIN tenant_users admin_tu ON admin_tu.tenant_id=admin_ur.tenant_id AND admin_tu.user_id=admin_ur.user_id
				WHERE admin_ur.tenant_id=$1 AND admin_role.is_tenant_admin
				  AND admin_role.deleted_at IS NULL AND admin_tu.status='active'
				  AND admin_tu.deleted_at IS NULL
			  ) <= 1
		)
	`, tenantID, userID).Scan(&lastAdmin); err != nil {
		return err
	}
	if lastAdmin {
		return ErrForbidden
	}
	res, err := tx.Exec(ctx, `UPDATE tenant_users SET deleted_at=NOW(),status='suspended',updated_at=NOW() WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL`, tenantID, userID)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "user:delete", "user", userID, nil); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=NOW() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenantID, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) SetMembershipStatus(ctx context.Context, tenantID, actorID, userID, status string) error {
	if status == "suspended" && actorID == userID {
		return ErrForbidden
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if status == "suspended" {
		if err = lockTenantForAdminChange(ctx, tx, tenantID); err != nil {
			return err
		}
		var lastAdmin bool
		if err = tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM user_roles ur
				JOIN roles r ON r.tenant_id=ur.tenant_id AND r.id=ur.role_id
				JOIN tenant_users tu ON tu.tenant_id=ur.tenant_id AND tu.user_id=ur.user_id
				WHERE ur.tenant_id=$1 AND ur.user_id=$2
				  AND r.is_tenant_admin AND r.deleted_at IS NULL
				  AND tu.status='active' AND tu.deleted_at IS NULL
				  AND (
					SELECT COUNT(DISTINCT admin_ur.user_id)
					FROM user_roles admin_ur
					JOIN roles admin_role ON admin_role.tenant_id=admin_ur.tenant_id AND admin_role.id=admin_ur.role_id
					JOIN tenant_users admin_tu ON admin_tu.tenant_id=admin_ur.tenant_id AND admin_tu.user_id=admin_ur.user_id
					WHERE admin_ur.tenant_id=$1 AND admin_role.is_tenant_admin
					  AND admin_role.deleted_at IS NULL AND admin_tu.status='active'
					  AND admin_tu.deleted_at IS NULL
				  ) <= 1
			)
		`, tenantID, userID).Scan(&lastAdmin); err != nil {
			return err
		}
		if lastAdmin {
			return ErrForbidden
		}
	}
	res, err := tx.Exec(ctx, `UPDATE tenant_users SET status=$1,deleted_at=NULL,updated_at=NOW() WHERE tenant_id=$2 AND user_id=$3 AND deleted_at IS NULL`, status, tenantID, userID)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	action := "membership:suspend"
	if status == "active" {
		action = "membership:activate"
	} else {
		if _, err = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=NOW() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenantID, userID); err != nil {
			return err
		}
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, action, "membership", userID, nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) AssociateUser(ctx context.Context, tenantID, actorID, email string) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var userID string
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE LOWER(email)=LOWER($1) AND deleted_at IS NULL`, strings.TrimSpace(email)).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id,status) VALUES($1,$2,'active') ON CONFLICT(tenant_id,user_id) DO UPDATE SET deleted_at=NULL,status='active',updated_at=NOW()`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "membership:create", "membership", userID, nil); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetUser(ctx, tenantID, userID)
}

func pgError(err error) error { return fmt.Errorf("database error: %w", err) }

func (r *Repository) ListRoles(ctx context.Context, tenantID string, page, limit int) ([]map[string]any, int, error) {
	offset := (page - 1) * limit
	var total int
	if err := r.db.QueryRow(ctx, `SELECT COUNT(*) FROM roles WHERE tenant_id=$1 AND deleted_at IS NULL`, tenantID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.db.Query(ctx, `SELECT id,name,COALESCE(description,''),created_at,updated_at FROM roles WHERE tenant_id=$1 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, desc string
		var created, updated time.Time
		if err := rows.Scan(&id, &name, &desc, &created, &updated); err != nil {
			return nil, 0, err
		}
		items = append(items, map[string]any{"id": id, "name": name, "description": desc, "created_at": created, "updated_at": updated})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (r *Repository) CreateRole(ctx context.Context, tenantID, actorID string, req RoleRequest) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id, name, desc string
	var created, updated time.Time
	err = tx.QueryRow(ctx, `INSERT INTO roles(tenant_id,name,description) VALUES($1,$2,$3) RETURNING id,name,COALESCE(description,''),created_at,updated_at`, tenantID, req.Name, req.Description).Scan(&id, &name, &desc, &created, &updated)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "role:create", "role", id, nil); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "name": name, "description": desc, "created_at": created, "updated_at": updated}, nil
}

func (r *Repository) GetRole(ctx context.Context, tenantID, id string) (map[string]any, error) {
	var name, desc string
	var created, updated time.Time
	err := r.db.QueryRow(ctx, `SELECT name,COALESCE(description,''),created_at,updated_at FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL`, tenantID, id).Scan(&name, &desc, &created, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "name": name, "description": desc, "created_at": created, "updated_at": updated}, nil
}

func (r *Repository) UpdateRole(ctx context.Context, tenantID, actorID, id string, req RoleRequest) (map[string]any, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	res, err := tx.Exec(ctx, `UPDATE roles SET name=$1,description=$2,updated_at=NOW() WHERE tenant_id=$3 AND id=$4 AND deleted_at IS NULL`, req.Name, req.Description, tenantID, id)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if res.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "role:update", "role", id, nil); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetRole(ctx, tenantID, id)
}

func (r *Repository) DeleteRole(ctx context.Context, tenantID, actorID, id string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var isTenantAdmin bool
	if err = tx.QueryRow(ctx, `
		SELECT is_tenant_admin FROM roles
		WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL
		FOR UPDATE
	`, tenantID, id).Scan(&isTenantAdmin); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if isTenantAdmin {
		return ErrForbidden
	}
	res, err := tx.Exec(ctx, `UPDATE roles SET deleted_at=NOW(),updated_at=NOW() WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL`, tenantID, id)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err = r.Audit(ctx, tx, tenantID, actorID, "role:delete", "role", id, nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) AssignRoles(ctx context.Context, tenantID, actorID, userID string, roleIDs []string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if len(roleIDs) > 0 {
		if err = lockTenantForAdminChange(ctx, tx, tenantID); err != nil {
			return err
		}
	}
	var member bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL AND status='active')`, tenantID, userID).Scan(&member); err != nil {
		return err
	}
	if !member {
		return ErrNotFound
	}
	for _, roleID := range roleIDs {
		var belongs bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL)`, tenantID, roleID).Scan(&belongs); err != nil {
			return err
		}
		if !belongs {
			return ErrNotFound
		}
		var grantsExcess bool
		if err = tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM role_permissions target_rp
				JOIN permissions target_p ON target_p.id=target_rp.permission_id
				WHERE target_rp.tenant_id=$1 AND target_rp.role_id=$2
				  AND NOT EXISTS (
					SELECT 1 FROM user_roles actor_ur
					JOIN role_permissions actor_rp ON actor_rp.tenant_id=actor_ur.tenant_id AND actor_rp.role_id=actor_ur.role_id
					JOIN roles actor_role ON actor_role.tenant_id=actor_ur.tenant_id AND actor_role.id=actor_ur.role_id
					JOIN tenant_users actor_member ON actor_member.tenant_id=actor_ur.tenant_id AND actor_member.user_id=actor_ur.user_id
					JOIN users actor_user ON actor_user.id=actor_ur.user_id
					WHERE actor_ur.tenant_id=$1 AND actor_ur.user_id=$3
					  AND actor_role.deleted_at IS NULL
					  AND actor_member.deleted_at IS NULL AND actor_member.status='active'
					  AND actor_user.deleted_at IS NULL
					  AND actor_rp.permission_id=target_p.id
				  )
			)`, tenantID, roleID, actorID).Scan(&grantsExcess); err != nil {
			return err
		}
		if grantsExcess {
			return ErrForbidden
		}
		if _, err = tx.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, tenantID, userID, roleID); err != nil {
			return err
		}
		if err = r.Audit(ctx, tx, tenantID, actorID, "role:assign", "role", roleID, map[string]any{"user_id": userID}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (r *Repository) RemoveRoles(ctx context.Context, tenantID, actorID, userID string, roleIDs []string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if len(roleIDs) > 0 {
		if err = lockTenantForAdminChange(ctx, tx, tenantID); err != nil {
			return err
		}
	}
	var member bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL)`, tenantID, userID).Scan(&member); err != nil {
		return err
	}
	if !member {
		return ErrNotFound
	}
	var removesAdminRole bool
	if err = tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM user_roles ur
			JOIN roles r ON r.tenant_id=ur.tenant_id AND r.id=ur.role_id
			WHERE ur.tenant_id=$1 AND ur.user_id=$2
			  AND r.is_tenant_admin AND r.deleted_at IS NULL
			  AND r.id::text = ANY($3::text[])
			  AND (
				SELECT COUNT(DISTINCT admin_ur.user_id)
				FROM user_roles admin_ur
				JOIN roles admin_role ON admin_role.tenant_id=admin_ur.tenant_id AND admin_role.id=admin_ur.role_id
				JOIN tenant_users admin_tu ON admin_tu.tenant_id=admin_ur.tenant_id AND admin_tu.user_id=admin_ur.user_id
				WHERE admin_ur.tenant_id=$1 AND admin_role.is_tenant_admin
				  AND admin_role.deleted_at IS NULL AND admin_tu.status='active'
				  AND admin_tu.deleted_at IS NULL
			  ) <= 1
		)
	`, tenantID, userID, roleIDs).Scan(&removesAdminRole); err != nil {
		return err
	}
	if removesAdminRole {
		return ErrForbidden
	}
	for _, roleID := range roleIDs {
		var roleExists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL)`, tenantID, roleID).Scan(&roleExists); err != nil {
			return err
		}
		if !roleExists {
			return ErrNotFound
		}
	}
	for _, roleID := range roleIDs {
		res, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2 AND role_id=$3`, tenantID, userID, roleID)
		if err != nil {
			return err
		}
		if res.RowsAffected() > 0 {
			if err = r.Audit(ctx, tx, tenantID, actorID, "role:remove", "role", roleID, map[string]any{"user_id": userID}); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func (r *Repository) GetUserRoles(ctx context.Context, tenantID, userID string) ([]map[string]any, error) {
	var member bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL)`, tenantID, userID).Scan(&member); err != nil {
		return nil, err
	}
	if !member {
		return nil, ErrNotFound
	}
	rows, err := r.db.Query(ctx, `SELECT r.id,r.name,COALESCE(r.description,'') FROM user_roles ur JOIN roles r ON r.id=ur.role_id AND r.tenant_id=ur.tenant_id WHERE ur.tenant_id=$1 AND ur.user_id=$2 AND r.deleted_at IS NULL`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, desc string
		if err := rows.Scan(&id, &name, &desc); err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"id": id, "name": name, "description": desc})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (r *Repository) ListPermissions(ctx context.Context) ([]map[string]any, error) {
	rows, err := r.db.Query(ctx, `SELECT id,resource,action,COALESCE(description,'') FROM permissions ORDER BY resource,action`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, res, act, desc string
		if err := rows.Scan(&id, &res, &act, &desc); err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"id": id, "resource": res, "action": act, "description": desc})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (r *Repository) GetRolePermissions(ctx context.Context, tenantID, roleID string) ([]map[string]any, error) {
	var roleExists bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL)`, tenantID, roleID).Scan(&roleExists); err != nil {
		return nil, err
	}
	if !roleExists {
		return nil, ErrNotFound
	}
	rows, err := r.db.Query(ctx, `SELECT p.id,p.resource,p.action,COALESCE(p.description,'') FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id JOIN roles r ON r.id=rp.role_id AND r.tenant_id=rp.tenant_id WHERE rp.tenant_id=$1 AND rp.role_id=$2 AND r.deleted_at IS NULL`, tenantID, roleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, res, act, desc string
		if err := rows.Scan(&id, &res, &act, &desc); err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"id": id, "resource": res, "action": act, "description": desc})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (r *Repository) AssignPermissions(ctx context.Context, tenantID, actorID, roleID string, permissionIDs []string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var roleExists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL)`, tenantID, roleID).Scan(&roleExists); err != nil {
		return err
	}
	if !roleExists {
		return ErrNotFound
	}
	for _, permissionID := range permissionIDs {
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM permissions WHERE id=$1)`, permissionID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		var actorHasPermission bool
		if err = tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM user_roles ur
				JOIN role_permissions rp ON rp.tenant_id=ur.tenant_id AND rp.role_id=ur.role_id
				JOIN roles r ON r.tenant_id=ur.tenant_id AND r.id=ur.role_id
				JOIN tenant_users tu ON tu.tenant_id=ur.tenant_id AND tu.user_id=ur.user_id
				JOIN users u ON u.id=ur.user_id
				JOIN tenants t ON t.id=ur.tenant_id
				WHERE ur.tenant_id=$1 AND ur.user_id=$2 AND rp.permission_id=$3
				  AND r.deleted_at IS NULL AND tu.deleted_at IS NULL AND tu.status='active'
				  AND u.deleted_at IS NULL AND t.status='active'
			)`, tenantID, actorID, permissionID).Scan(&actorHasPermission); err != nil {
			return err
		}
		if !actorHasPermission {
			return ErrForbidden
		}
		if _, err = tx.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, tenantID, roleID, permissionID); err != nil {
			return err
		}
		if err = r.Audit(ctx, tx, tenantID, actorID, "permission:assign", "permission", permissionID, map[string]any{"role_id": roleID}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (r *Repository) RemovePermissions(ctx context.Context, tenantID, actorID, roleID string, permissionIDs []string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var roleExists, isTenantAdmin bool
	if err = tx.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL),
		       COALESCE((SELECT is_tenant_admin FROM roles WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL), FALSE)
	`, tenantID, roleID).Scan(&roleExists, &isTenantAdmin); err != nil {
		return err
	}
	if !roleExists {
		return ErrNotFound
	}
	if isTenantAdmin {
		return ErrForbidden
	}
	for _, permissionID := range permissionIDs {
		res, err := tx.Exec(ctx, `DELETE FROM role_permissions WHERE tenant_id=$1 AND role_id=$2 AND permission_id=$3`, tenantID, roleID, permissionID)
		if err != nil {
			return err
		}
		if res.RowsAffected() > 0 {
			if err = r.Audit(ctx, tx, tenantID, actorID, "permission:remove", "permission", permissionID, map[string]any{"role_id": roleID}); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func (r *Repository) EffectivePermissions(ctx context.Context, tenantID, userID string) ([]map[string]any, error) {
	var member bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users tu JOIN users u ON u.id=tu.user_id WHERE tu.tenant_id=$1 AND tu.user_id=$2 AND tu.deleted_at IS NULL AND tu.status='active' AND u.deleted_at IS NULL)`, tenantID, userID).Scan(&member); err != nil {
		return nil, err
	}
	if !member {
		return nil, ErrNotFound
	}
	rows, err := r.db.Query(ctx, `SELECT DISTINCT p.resource,p.action FROM user_roles ur JOIN role_permissions rp ON rp.tenant_id=ur.tenant_id AND rp.role_id=ur.role_id JOIN roles r ON r.id=ur.role_id AND r.tenant_id=ur.tenant_id JOIN permissions p ON p.id=rp.permission_id WHERE ur.tenant_id=$1 AND ur.user_id=$2 AND r.deleted_at IS NULL`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var res, act string
		if err := rows.Scan(&res, &act); err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"permission": res + ":" + act})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (r *Repository) ListAudit(ctx context.Context, tenantID string, page, limit int, action, from, to string) ([]map[string]any, int, error) {
	offset := (page - 1) * limit
	where := ` WHERE tenant_id=$1`
	args := []any{tenantID}
	n := 1
	if action != "" {
		n++
		where += fmt.Sprintf(" AND action=$%d", n)
		args = append(args, action)
	}
	if from != "" {
		n++
		where += fmt.Sprintf(" AND created_at>=to_timestamp($%d,'YYYY-MM-DD')", n)
		args = append(args, from)
	}
	if to != "" {
		n++
		where += fmt.Sprintf(" AND created_at<(to_timestamp($%d,'YYYY-MM-DD') + interval '1 day')", n)
		args = append(args, to)
	}
	var total int
	if err := r.db.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT id,actor_id,action,target_type,target_id,metadata,created_at FROM audit_logs` + where + fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", n+1, n+2)
	args = append(args, limit, offset)
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, targetType string
		var actor *string
		var targetID *string
		var actionName string
		var metadata map[string]any
		var created time.Time
		if err := rows.Scan(&id, &actor, &actionName, &targetType, &targetID, &metadata, &created); err != nil {
			return nil, 0, err
		}
		items = append(items, map[string]any{"id": id, "actor_id": actor, "action": actionName, "target_type": targetType, "target_id": targetID, "metadata": metadata, "created_at": created})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}
