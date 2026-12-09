# Entity Relationship Diagram

```mermaid
erDiagram
    TENANTS ||--o{ TENANT_USERS : has
    USERS ||--o{ TENANT_USERS : belongs
    TENANTS ||--o{ ROLES : owns
    USERS ||--o{ USER_ROLES : assigned
    ROLES ||--o{ USER_ROLES : includes
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : maps
    TENANTS ||--o{ REFRESH_TOKENS : issues
    USERS ||--o{ REFRESH_TOKENS : owns
    TENANTS ||--o{ AUDIT_LOGS : records
    USERS o|--o{ AUDIT_LOGS : acts

    TENANTS { uuid id PK string code UK string status }
    USERS { uuid id PK string email UK boolean is_platform_admin }
    TENANT_USERS { uuid tenant_id PK,FK uuid user_id PK,FK string status string first_name string last_name }
    ROLES { uuid id PK uuid tenant_id FK string name boolean is_tenant_admin }
    PERMISSIONS { uuid id PK string resource string action }
    USER_ROLES { uuid tenant_id FK uuid user_id FK uuid role_id FK }
    ROLE_PERMISSIONS { uuid tenant_id FK uuid role_id FK uuid permission_id FK }
    REFRESH_TOKENS { uuid id PK uuid tenant_id FK uuid user_id FK uuid family_id string token_hash UK }
    AUDIT_LOGS { uuid id PK uuid tenant_id FK uuid actor_id FK string action }
```
