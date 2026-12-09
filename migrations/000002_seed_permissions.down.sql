
DELETE FROM permissions
WHERE (resource, action) IN (
    ('tenant', 'read'),
    ('tenant', 'update'),
    ('user', 'create'),
    ('user', 'read'),
    ('user', 'update'),
    ('user', 'delete'),
    ('role', 'create'),
    ('role', 'read'),
    ('role', 'update'),
    ('role', 'delete'),
    ('role', 'assign'),
    ('permission', 'read'),
    ('permission', 'assign'),
    ('audit', 'read')
);
