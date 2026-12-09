# Architecture

The API is a modular Go monolith. Authentication and tenant-onboarding workflows use handlers, services, and repositories. Management handlers currently validate requests and call the management repository directly; the management service is used for password hashing and onboarding orchestration. Repositories own parameterized SQL and transaction boundaries. The PostgreSQL pool, Redis client, token manager, repositories, and handlers are initialized at startup.

JWT middleware establishes tenant and user context from validated claims. Platform routes use a separate platform token and recheck the platform-admin flag in PostgreSQL. Tenant RBAC checks active membership, roles, and permissions against PostgreSQL. Redis is a best-effort permission cache; it never grants access by itself.

Tenant onboarding creates the tenant, first active administrator membership, protected Admin role, role permissions, and audit records in one transaction. Tenant-admin changes serialize on the tenant row to prevent concurrent removals from eliminating all active admins. Refresh-token rotation stores only token hashes and carries a family identifier; reuse revokes the active tokens in that family.

Docker Compose runs the API with a restricted database role and runs migrations as the database administrator. Production deployments should likewise separate application and migration credentials.
