# Architecture

The API follows Handler -> Service -> Repository -> PostgreSQL with Gin dependency injection. JWT middleware establishes the tenant and user context. RBAC middleware verifies database membership and effective permissions. Redis is a best-effort permission cache; PostgreSQL remains authoritative. Mutations run in transactions and add audit rows atomically.
