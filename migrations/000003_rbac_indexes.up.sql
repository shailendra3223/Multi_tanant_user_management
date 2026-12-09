INSERT INTO permissions (resource, action, description)
VALUES ('tenant', 'create', 'Create organizations')
ON CONFLICT (resource, action) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_users_deleted
    ON users(id) WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_tenant_users_status
    ON tenant_users(tenant_id, status)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_action_date
    ON audit_logs(tenant_id, action, created_at DESC);
