ALTER TABLE tenant_users
    DROP COLUMN IF EXISTS first_name,
    DROP COLUMN IF EXISTS last_name;
