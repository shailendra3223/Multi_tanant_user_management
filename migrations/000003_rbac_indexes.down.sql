DROP INDEX IF EXISTS idx_audit_logs_tenant_action_date;
DROP INDEX IF EXISTS idx_tenant_users_status;
DROP INDEX IF EXISTS idx_users_deleted;
DELETE FROM permissions p
WHERE p.resource = 'tenant'
  AND p.action = 'create'
  AND NOT EXISTS (
      SELECT 1
      FROM role_permissions rp
      WHERE rp.permission_id = p.id
  );
