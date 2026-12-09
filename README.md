# Multi-Tenant User Management System

A Go REST API for multiple organizations sharing one PostgreSQL database and schema. Authentication uses tenant-scoped JWT access tokens and rotating refresh tokens. Authorization uses tenant-local roles and global permission definitions.

## Requirements and stack

- Go 1.27.5
- PostgreSQL 16+
- Redis 7+
- Docker Compose (optional)
- Gin, pgx/v5, Redis, JWT v5, bcrypt, UUID

## Architecture

Handlers validate HTTP input and map errors to the common response envelope. Authentication workflows use a service layer; management handlers currently call the management repository directly, except that its small service hashes user passwords and coordinates tenant onboarding. Repositories own parameterized SQL and transaction boundaries. JWT middleware verifies identity and membership; RBAC middleware derives the tenant solely from verified claims and checks PostgreSQL permissions before allowing a request.

```text
cmd/api -> internal/{auth,management,middleware}
                         |             |
                    PostgreSQL       Redis
migrations/    docs/    cmd/seed
```

See [architecture](docs/architecture.md), [design document](docs/design-document.md), [ER diagram](docs/er-diagram.md), and [OpenAPI](docs/openapi.yaml).

## Local configuration

The setup intentionally does not overwrite an existing `.env`:

```bash
test -f .env || cp .env.example .env
```

Set `JWT_SECRET` to a cryptographically random value of at least 32 bytes, `PLATFORM_ADMIN_BOOTSTRAP_SECRET` to a separate random value, `POSTGRES_PASSWORD`, and `SEED_PASSWORD` (12-72 bytes). `DATABASE_URL` should point to a database you intend to use. Never commit `.env`; `.gitignore` excludes it. The example file contains placeholders and is not suitable for production.

Important settings: `APP_PORT`, `APP_ENV`, `DATABASE_URL`, `DB_MAX_CONNECTIONS`, `DB_MIN_CONNECTIONS`, `JWT_SECRET`, `JWT_ACCESS_EXPIRY`, `JWT_REFRESH_EXPIRY`, `REDIS_ADDR`, `REDIS_PASSWORD`, `REDIS_DB`, and `PERMISSION_CACHE_TTL`.

## Run with Docker Compose

Docker Compose starts PostgreSQL and Redis, creates or updates a least-privilege application role, applies pending numbered migrations using the database administrator, then starts the API using the restricted application role. Its named database volume is persistent; do not use `down -v` if you need that data.

```bash
docker compose config
docker compose up -d --build
curl http://localhost:8080/health
```

The local Compose PostgreSQL defaults are for development only. Configure strong, distinct `POSTGRES_PASSWORD` and `POSTGRES_APP_PASSWORD` values in `.env`; Compose refuses to start the role setup if the app password is missing or matches the database administrator password. If `.env` already exists, add or update just the `POSTGRES_APP_PASSWORD` entry rather than replacing the file. Use URI-safe characters in the app password or percent-encode it in a custom `COMPOSE_DATABASE_URL`. The API role receives DML rights only; migrations run with the database administrator. `docker compose run --rm migrate` applies pending migrations without dropping tables or volumes.

## Run without Docker

Start PostgreSQL and Redis independently, configure `.env`, apply SQL migration files in ascending order using your migration runner, then:

```bash
go mod download
go run ./cmd/api
```

Do not run schema migrations against a database until its target and backup policy are confirmed. `cmd/seed` is limited to `APP_ENV=development`:

```bash
go run ./cmd/seed
```

It reads `SEED_PASSWORD` from the process environment or `.env`.

## Platform administrator bootstrap and demo login

In development only, create the initial platform administrator once. The endpoint refuses to bootstrap if an administrator already exists and does not promote or overwrite an existing user:

```bash
curl -X POST http://localhost:8080/api/v1/platform/bootstrap \
  -H 'Content-Type: application/json' \
  -d '{"email":"platform@example.test","password":"<12-72-byte-password>","first_name":"Platform","last_name":"Admin","bootstrap_secret":"<PLATFORM_ADMIN_BOOTSTRAP_SECRET>"}'
```

Platform login returns a platform-scoped access token without a tenant claim:

```bash
curl -X POST http://localhost:8080/api/v1/platform/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"platform@example.test","password":"<12-72-byte-password>"}'
```

Use the development seed for tenant demo accounts, then log in with `admin@alpha.example` / the configured `SEED_PASSWORD` and tenant code `ALPHA` (or `admin@beta.example` / `BETA`).

Platform administrators onboard tenants with the tenant name/code and first tenant administrator credentials in one atomic request. The transaction creates or safely reuses the global identity, active membership, protected Admin role, its permissions, and audit records. A reused global identity keeps its existing password; the submitted admin password is only used when creating a new identity:

```bash
curl -X POST http://localhost:8080/api/v1/platform/tenants \
  -H "Authorization: Bearer <PLATFORM_ACCESS_TOKEN>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Example Organization","code":"EXAMPLE","admin_email":"admin@example.test","admin_password":"<12-72-byte-password>","admin_first_name":"Tenant","admin_last_name":"Admin"}'
```

## Authentication and authorization

- Login verifies the tenant is active, the global user is not deleted, and the tenant membership is active.
- Access JWTs are short-lived and validate HS256, issuer, audience, type, and expiration.
- Refresh tokens are stored as SHA-256 hashes, grouped into session families, and rotated transactionally. Reuse of a previous token rejects the request and revokes every still-active refresh token in that family.
- Logout revokes the refresh-token family. Existing access tokens remain usable until expiration; access-token revocation is not implemented.
- A tenant always has a protected Admin role and active administrator membership. Self-deletion/suspension, removal of the final administrator, and deletion of the protected Admin role are rejected.
- `Authenticate` checks tenant membership on every protected request. Suspended tenants and suspended/deleted memberships receive 403.
- `RequirePermission(resource, action)` checks effective tenant permissions against PostgreSQL. Redis caches the permission set, but the database remains authoritative on each authorization decision to make revocation immediate.
- Role assignment cannot grant a role with permissions the actor does not hold; permission assignment cannot grant a permission the actor does not hold.
- Tenant APIs never accept a tenant ID from a header, query string, or body. Platform routes require a separate platform token and a current database admin flag.

## API endpoints

All versioned endpoints use `/api/v1`; tenant management paths use the verified tenant from the JWT.

| Group | Endpoints |
|---|---|
| Auth | `POST /auth/login`, `/auth/refresh`, `/auth/logout`; `GET /auth/me` |
| Platform | `POST /platform/bootstrap`, `/platform/login`; `GET/POST /platform/tenants`; `GET/PUT /platform/tenants/{id}`; `PATCH /platform/tenants/{id}/activate` and `/suspend` |
| Tenant | `GET/PUT /tenant` |
| Users | `GET/POST /users`; `POST /users/associate`; `GET/PUT/DELETE /users/{id}`; `PATCH /users/{id}/membership`; `GET/PUT/DELETE /users/{id}/roles`; `GET /users/{id}/permissions` |
| Roles | `GET/POST /roles`; `GET/PUT/DELETE /roles/{id}`; `GET/PUT/DELETE /roles/{id}/permissions` |
| Permissions | `GET /permissions`; `GET /permissions/me` |
| Audit | `GET /audit` with `page`, `limit`, `action`, `from`, and `to` filters |

Typical success and error envelopes are `{ "success": true, "message": "...", "data": {} }` and `{ "success": false, "message": "...", "error": { "code": "...", "message": "..." } }`. Common statuses are 200, 201, 400, 401, 403, 404, 409, 429, and 500. Pagination defaults to 20 and is capped at 100. Tenant-scoped resources outside the caller's tenant return 404.

For Swagger UI, run `docker run --rm -p 8081:8080 -e SWAGGER_JSON=/spec/openapi.yaml -v "$PWD/docs/openapi.yaml:/spec/openapi.yaml:ro" swaggerapi/swagger-ui` and visit `http://localhost:8081`.

## Isolated integration tests

Integration tests only run when `TEST_DATABASE_URL` names a database ending in `_test`. They create a random schema, apply migrations there, and drop only that schema. They never touch development tables. Redis invalidation integration testing requires a dedicated Redis at `REDIS_TEST_ADDR`.

With Docker available, the test profile starts an ephemeral PostgreSQL data directory and an isolated Redis port:

```bash
docker compose --profile test up -d --wait --wait-timeout 60 postgres-test redis-test
TEST_DATABASE_URL='postgres://postgres:test-only-local-password@127.0.0.1:55432/tenant_management_test?sslmode=disable' \
REDIS_TEST_ADDR=127.0.0.1:6380 go test -v ./...
TEST_DATABASE_URL='postgres://postgres:test-only-local-password@127.0.0.1:55432/tenant_management_test?sslmode=disable' \
REDIS_TEST_ADDR=127.0.0.1:6380 go test -race ./...
docker compose --profile test stop postgres-test redis-test
```

Without Docker, start a separate disposable PostgreSQL database named `tenant_management_test` and Redis instance, then set the same environment variables. Never point `TEST_DATABASE_URL` at development or production databases.

## Development checks

```bash
go fmt ./...
go mod tidy
go vet ./...
go build ./...
go test -v ./...
go test -race ./...
go test -cover ./...
docker compose config
```

## Security and known limitations

- Password hashes and refresh-token hashes are never returned by API responses.
- Authentication audit entries never contain credentials or tokens.
- Login rate limiting is process-local; use a shared limiter for multi-instance production.
- Tenant-specific profile names are stored on membership rows; email and password remain global and cannot be changed through tenant user updates.
- Platform bootstrap is development-only and one-time. Protect the bootstrap secret and disable the endpoint in production via `APP_ENV`.
- Migrations are additive. Migration `000004` adds tenant-local profile overrides; `000005` marks protected tenant-admin roles and adds refresh-token families. Applying `000005` revokes currently active refresh tokens once because existing token chains cannot be reconstructed safely.
- Redis is optional for authorization correctness; permission evaluation falls back to PostgreSQL.
- No migration is automatically run by the Go binary. Compose has an explicit migration service.
