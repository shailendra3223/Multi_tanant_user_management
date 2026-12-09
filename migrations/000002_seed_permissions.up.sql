
INSERT INTO permissions (resource, action, description)
VALUES
    ('tenant', 'read', 'View organization'),
    ('tenant', 'update', 'Update organization'),

    ('user', 'create', 'Create users'),
    ('user', 'read', 'View users'),
    ('user', 'update', 'Update users'),
    ('user', 'delete', 'Soft delete users'),

    ('role', 'create', 'Create roles'),
    ('role', 'read', 'View roles'),
    ('role', 'update', 'Update roles'),
    ('role', 'delete', 'Delete roles'),
    ('role', 'assign', 'Assign roles to users'),

    ('permission', 'read', 'View permissions'),
    ('permission', 'assign', 'Assign permissions to roles'),

    ('audit', 'read', 'View audit logs')

ON CONFLICT (resource, action) DO NOTHING;
