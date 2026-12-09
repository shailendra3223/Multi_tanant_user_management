# Design Document

## Architecture and boundaries

The application uses a modular Go monolith. Gin handlers bind and validate HTTP requests and map errors. Authentication and tenant onboarding use services for orchestration/password hashing; most management handlers currently call the management repository directly. Repositories own parameterized queries and transaction boundaries. The database pool, Redis client, token manager, repositories, and handlers are constructed at startup and passed explicitly. Request contexts flow through middleware and repository calls. The HTTP server has bounded read/write/header/idle timeouts and graceful shutdown.

The monolith is an intentional starting point: tenant management, identity, roles, permissions, audit, and authentication share transaction boundaries and can be deployed together. Packages can later be separated behind stable interfaces if independent scaling or organizational ownership requires it.

## Tenant isolation and relational design

All tenants share PostgreSQL tables. `tenant_users` represents a user’s membership and stores tenant-local profile-name overrides; global email/password identity remains on `users`. Roles belong to one tenant. `user_roles` and `role_permissions` include `tenant_id` and composite foreign keys, preventing a role from another tenant from being assigned. Membership, role, and user queries include the tenant key and active/deleted filters. Cross-tenant resources intentionally map to 404 to avoid exposing their existence.

For regular tenant requests, the tenant ID comes only from a verified access token. Middleware validates the signing algorithm, issuer, audience, expiration, and token type, then checks that the user and membership are active and the tenant is not suspended. Platform endpoints are separated and accept only a platform token whose subject remains flagged as a platform administrator in the database. Platform bootstrap is one-time, development-only, and protected by a configured secret.

Platform tenant onboarding creates the tenant, first active membership, protected tenant-admin role, all seeded tenant permissions, and audit entries in one transaction. Global identities are reused by email without replacing their existing password hash. The administrator role is marked in schema rather than inferred from its mutable display name. Changes that could remove an administrator serialize on the tenant row; the last active administrator cannot be suspended, deleted, or stripped of the protected role.

## Authentication and session lifecycle

Passwords use bcrypt and are never serialized. Access JWTs use HS256, a short configurable lifetime, issuer/audience claims, and UUID subject/tenant claims. Platform tokens are a distinct type without tenant scope and cannot be accepted by tenant middleware.

Refresh tokens are signed JWTs, but only their SHA-256 hashes are persisted. Each login creates a family ID, inherited by every rotated token. Rotation locks and validates the stored token, revokes it, inserts the replacement, and audits the event in one transaction. Reuse of a revoked token rejects the request and atomically revokes all still-active tokens in that family. Expired, inactive-membership, and logged-out tokens are rejected. Logout revokes the complete family. Migration `000005` revokes existing active refresh tokens once because prior token-family relationships cannot be inferred. Access tokens remain valid through their short expiration because per-token access revocation is not implemented; add a deny-list or session-version claim if immediate access-token revocation becomes a requirement.

Login throttling currently uses an in-process fixed window. It reduces basic brute-force attempts on one instance but is not coordinated across replicas and its address map is process-local; a shared Redis-backed limiter is a production scaling improvement.

## RBAC, cache, and audit

Global permission definitions use `resource:action` pairs, while roles and assignments are tenant-local. Authorization derives permission membership from active tenant assignments and active roles. Actors cannot assign roles containing permissions they do not already possess, nor attach individual permissions they do not possess. The database is the source of truth for each authorization decision, so revocations take effect immediately.

Redis stores effective permission sets under `permissions:{tenant_id}:{user_id}` with a configurable TTL. It is an optimization/warm cache only: a DB verification is still performed before access is granted. Redis read/write failures therefore fall back safely to PostgreSQL. Role, permission, and membership mutations delete the affected tenant’s cache keys. If future performance work makes a cache hit sufficient to authorize, pair it with reliable invalidation or a permissions-version check before removing the database verification.

Mutations and their audit records are committed atomically. Audit entries are tenant-scoped and capture actor, action, target, time, and non-credential metadata. Query filters and pagination always retain the tenant predicate. Passwords, access tokens, and refresh tokens are excluded.

## Scaling, trade-offs, and future work

The PostgreSQL pool bounds connections and the schema includes indexes for common tenant, status, role, refresh-session, and audit queries. Docker Compose runs the API as a restricted application database role with DML grants, while the migration service uses the database administrator. Outside Compose, deployments should provision an equivalent least-privilege application role and a separate migration identity. Pagination has a 100-row maximum. SQL parameters are used for user input; only internally generated placeholder positions are assembled in filtered audit queries. Redis is non-critical, so temporary cache outages do not authorize incorrectly or block authorization.

The shared-schema model reduces operational overhead and supports cross-tenant global identities, but requires disciplined tenant predicates and composite constraints. More isolation-sensitive deployments could use PostgreSQL row-level security or separate schemas/databases. Other future work includes extracting a complete management service layer, shared rate limiting, access-token revocation, key rotation with `kid`, structured request logging and metrics, policy versioning, migration deployment gates, more precise error mapping, and independent integration suites for every API operation.
