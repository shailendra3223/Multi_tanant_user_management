
-- ==========================================
-- Multi-Tenant User Management System
-- Initial Database Schema
-- ==========================================

-- 1. Tenants
CREATE TABLE tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    code VARCHAR(50) NOT NULL UNIQUE,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_tenant_status
        CHECK (status IN ('active', 'suspended'))
);

-- 2. Global Users
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL,
    password_hash TEXT NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX idx_users_email
    ON users (LOWER(email));

-- 3. Tenant Membership
CREATE TABLE tenant_users (
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ,

    PRIMARY KEY (tenant_id, user_id),

    FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),

    FOREIGN KEY (user_id)
        REFERENCES users(id),

    CONSTRAINT chk_membership_status
        CHECK (status IN ('active', 'suspended'))
);

-- 4. Tenant-specific Roles
CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    name VARCHAR(100) NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ,

    FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),

    UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX idx_roles_tenant_name
    ON roles (tenant_id, LOWER(name))
    WHERE deleted_at IS NULL;

-- 5. Permissions
CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    resource VARCHAR(100) NOT NULL,
    action VARCHAR(50) NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (resource, action)
);

-- 6. User Role Assignments
CREATE TABLE user_roles (
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (tenant_id, user_id, role_id),

    FOREIGN KEY (tenant_id, user_id)
        REFERENCES tenant_users(tenant_id, user_id)
        ON DELETE CASCADE,

    FOREIGN KEY (tenant_id, role_id)
        REFERENCES roles(tenant_id, id)
        ON DELETE CASCADE
);

-- 7. Role Permission Mapping
CREATE TABLE role_permissions (
    tenant_id UUID NOT NULL,
    role_id UUID NOT NULL,
    permission_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (tenant_id, role_id, permission_id),

    FOREIGN KEY (tenant_id, role_id)
        REFERENCES roles(tenant_id, id)
        ON DELETE CASCADE,

    FOREIGN KEY (permission_id)
        REFERENCES permissions(id)
        ON DELETE CASCADE
);

-- 8. Refresh Tokens
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    FOREIGN KEY (tenant_id, user_id)
        REFERENCES tenant_users(tenant_id, user_id)
        ON DELETE CASCADE
);

-- 9. Audit Logs
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    actor_id UUID,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(100) NOT NULL,
    target_id UUID,
    metadata JSONB NOT NULL DEFAULT '{}',
    ip_address INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),

    FOREIGN KEY (actor_id)
        REFERENCES users(id)
);

-- ==========================================
-- Performance Indexes
-- ==========================================

CREATE INDEX idx_tenants_status
    ON tenants(status);

CREATE INDEX idx_tenant_users_active
    ON tenant_users(tenant_id, created_at, user_id)
    WHERE deleted_at IS NULL;

CREATE INDEX idx_tenant_users_user
    ON tenant_users(user_id, tenant_id);

CREATE INDEX idx_roles_tenant
    ON roles(tenant_id, created_at, id)
    WHERE deleted_at IS NULL;

CREATE INDEX idx_user_roles_role
    ON user_roles(tenant_id, role_id);

CREATE INDEX idx_role_permissions_permission
    ON role_permissions(permission_id);

CREATE INDEX idx_refresh_tokens_user
    ON refresh_tokens(tenant_id, user_id)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_refresh_tokens_expiry
    ON refresh_tokens(expires_at);

CREATE INDEX idx_audit_logs_tenant_date
    ON audit_logs(tenant_id, created_at DESC, id);

CREATE INDEX idx_audit_logs_actor
    ON audit_logs(tenant_id, actor_id);

CREATE INDEX idx_audit_logs_action
    ON audit_logs(tenant_id, action);
