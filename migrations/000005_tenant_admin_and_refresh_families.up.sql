ALTER TABLE roles
    ADD COLUMN is_tenant_admin BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE roles
SET is_tenant_admin = TRUE
WHERE LOWER(name) = 'admin'
  AND deleted_at IS NULL;

ALTER TABLE refresh_tokens
    ADD COLUMN family_id UUID NOT NULL DEFAULT gen_random_uuid();

UPDATE refresh_tokens
SET revoked_at = NOW()
WHERE revoked_at IS NULL;

CREATE INDEX idx_refresh_tokens_family_active
    ON refresh_tokens(family_id)
    WHERE revoked_at IS NULL;
