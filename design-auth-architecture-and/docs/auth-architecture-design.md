# SecureGate Auth Architecture & Security Model

## 1. Overview

SecureGate is a centralized OAuth2/JWT authentication and authorization gateway that fronts all platform microservices (metrics-ingest, pulsealert, statushub, etc.). It handles identity verification, token issuance, RBAC enforcement, API key management, and rate limiting.

## 2. Authentication Flow

### 2.1 OAuth2 Client Credentials Flow (Service-to-Service)

```
Client Service                  SecureGate                  Identity Store
     |                              |                           |
     |--- POST /oauth/token ------->|                           |
     |   (client_id, client_secret, |                           |
     |    grant_type=client_credentials)                        |
     |                              |--- validate credentials ->|
     |                              |<-- user+roles -----------|
     |                              |                           |
     |                              |--- check rate limit ---->|
     |                              |<-- allowed --------------|
     |                              |                           |
     |<-- { access_token, expires_in, token_type } ---         |
     |                              |                           |
```

### 2.2 OAuth2 Authorization Code Flow (User Login)

```
User Agent          SecureGate            Identity Provider      Microservice
   |                     |                       |                   |
   |-- GET /authorize -->|                       |                   |
   |                     |-- redirect to IdP --->|                   |
   |                     |                       |<-- user login ----|
   |                     |<-- auth code ---------|                   |
   |<-- 302 /callback?code=XXX ---|              |                   |
   |                     |                       |                   |
   |-- POST /oauth/token (code) -->|             |                   |
   |                     |-- exchange code ------>|                   |
   |                     |<-- user info ---------|                   |
   |                     |                       |                   |
   |<-- { access_token, refresh_token, id_token } |               |
   |                     |                       |                   |
   |-- GET /api/resource (Bearer token) -------->|                  |
   |                     |-- validate + RBAC ----|                  |
   |                     |-- forward request ----|------------------>|
   |                     |<-- response -----------|<-----------------|
   |<-- 200 JSON -------|                       |                   |
```

## 3. JWT Token Lifecycle

### 3.1 Token Types

| Token          | Purpose                        | Lifetime    | Storage           |
|----------------|--------------------------------|-------------|-------------------|
| Access Token   | API authorization              | 15 min      | Memory / httpOnly |
| Refresh Token  | Obtain new access tokens       | 7 days      | httpOnly cookie   |
| ID Token       | User identity (OIDC)           | 15 min      | Memory            |
| API Key Token  | Service-level long-lived auth  | 90 days     | Encrypted store   |

### 3.2 Access Token Structure

```json
{
  "header": {
    "alg": "RS256",
    "kid": "sg-key-2024-01",
    "typ": "JWT"
  },
  "payload": {
    "iss": "securegate",
    "sub": "user:uuid-or-service:client_id",
    "aud": "securegate-api",
    "exp": 1700000000,
    "iat": 1699999100,
    "jti": "unique-token-id",
    "scope": "metrics:read alerts:write",
    "roles": ["viewer"],
    "org_id": "org-uuid",
    "tenant_id": "tenant-uuid"
  }
}
```

### 3.3 Token Lifecycle States

```
[Issued] ---> [Active] ---> [Expired] ---> [Purged]
                |
                +-------> [Revoked] ---> [Purged]
                |
                +-------> [Refreshed] ---> (new [Issued])
```

- Revocation: Stored in Redis deny-list with TTL = remaining token lifetime
- Refresh: Refresh token is single-use; rotation enforced; old refresh token is revoked
- Key rotation: New key pairs added with new `kid`; old keys kept for validation until tokens expire

## 4. RBAC Permission Model

### 4.1 Role Definitions

| Role          | Scope              | Permissions                                                            |
|---------------|--------------------|------------------------------------------------------------------------|
| `admin`       | Organization-wide  | All operations; manage users, roles, API keys, service configs        |
| `operator`    | Organization-wide  | Read all; write alerts, status pages; manage incidents                |
| `editor`      | Service-scoped     | Read all; write metrics, status updates; cannot manage users/keys     |
| `viewer`      | Service-scoped     | Read-only access to metrics, status pages, alert configs              |
| `service`     | Machine-to-machine | Scoped to granted API key permissions; no user management             |

### 4.2 Permission Matrix

```
Resource              admin  operator  editor  viewer  service
───────────────────── ────── ──────── ─────── ─────── ────────
metrics:read            ✓       ✓        ✓       ✓       ✓*
metrics:write           ✓       ✓        ✓       ✗       ✓*
alerts:read             ✓       ✓        ✓       ✓       ✓*
alerts:write            ✓       ✓        ✗       ✗       ✓*
alerts:acknowledge      ✓       ✓        ✓       ✗       ✗
status:read             ✓       ✓        ✓       ✓       ✓*
status:write            ✓       ✓        ✓       ✗       ✗
incidents:manage        ✓       ✓        ✗       ✗       ✗
users:manage            ✓       ✗        ✗       ✗       ✗
api-keys:manage         ✓       ✗        ✗       ✗       ✗
config:manage           ✓       ✗        ✗       ✗       ✗

* service role permissions are defined per API key scope
```

### 4.3 Permission Evaluation

```
Decision = has_role(role) AND has_scope(required_scope) AND not_revoked(token)
```

1. Extract roles + scope from JWT claims
2. Match required permission against role's permission set
3. For service tokens, intersect JWT scope with API key's granted scopes
4. Deny if token is in revocation list

## 5. API Key Management

### 5.1 API Key Structure

- Prefix: `sg_live_` or `sg_test_` + 32-byte random hex string
- Stored as: SHA-256 hash of the key; prefix stored in cleartext for identification
- Key metadata: name, service, scopes, created_by, expires_at, last_used_at

### 5.2 API Key Lifecycle

```
[Create] ---> [Active] ---> [Rotated] ---> [Expired]
                |
                +-------> [Revoked]
```

- Rotation: New key created; old key enters 24-hour grace period then auto-revokes
- Expiration: Keys auto-expire; configurable per-key (max 90 days)
- Audit: All key operations logged with actor, timestamp, IP

## 6. Rate Limiting Strategy

### 6.1 Multi-Tier Rate Limits

| Tier         | Key                  | Limit                    | Window    |
|--------------|----------------------|--------------------------|-----------|
| Global       | IP address           | 1000 req                 | 1 min     |
| Per-Token    | JWT jti / API key ID | 100 req (viewer)         | 1 min     |
|              |                      | 300 req (editor)         | 1 min     |
|              |                      | 500 req (operator)       | 1 min     |
|              |                      | 1000 req (admin/service) | 1 min     |
| Per-Endpoint | route + token        | 20 req (write endpoints) | 1 min     |
| Burst        | IP + token           | 2x tier limit (token bk) | 10 sec    |

### 6.2 Implementation

- Algorithm: Sliding window counter using Redis
- Headers returned: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`
- 429 response: `Retry-After` header + JSON body with `retry_after` field
- Circuit breaker: After 5 consecutive 429s within 60s, block for 5 min

### 6.3 Rate Limit Response

```json
{
  "error": "rate_limit_exceeded",
  "message": "Rate limit exceeded. Retry after 45 seconds.",
  "retry_after": 45,
  "limit": 100,
  "window": "60s"
}
```

## 7. API Contracts

### 7.1 Token Endpoint

```
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=xxx&client_secret=xxx&scope=metrics:read+alerts:write

Response 200:
{ "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 900, "scope": "metrics:read alerts:write" }

Response 401:
{ "error": "invalid_client", "error_description": "Invalid client credentials" }
```

### 7.2 Authorize Endpoint

```
GET /oauth/authorize?response_type=code&client_id=xxx&redirect_uri=xxx&scope=openid+profile&state=xyz

Response 302: redirect to IdP or callback with code
```

### 7.3 API Key Endpoints

```
POST   /api/v1/keys                  - Create API key
GET    /api/v1/keys                  - List API keys (metadata only)
GET    /api/v1/keys/:key_prefix      - Get key metadata
DELETE /api/v1/keys/:key_prefix      - Revoke key
POST   /api/v1/keys/:key_prefix/rotate - Rotate key

Request (Create):
{ "name": "metrics-ingest-prod", "scopes": ["metrics:write"], "expires_in_days": 90, "service": "metrics-ingest" }

Response 201:
{ "id": "key-uuid", "key": "sg_live_abc123...", "name": "metrics-ingest-prod",
  "scopes": ["metrics:write"], "expires_at": "2024-03-01T00:00:00Z", "created_at": "..." }
```

### 7.4 Token Introspection

```
POST /oauth/introspect
Authorization: Bearer <admin_token>

{ "token": "eyJ..." }

Response 200:
{ "active": true, "sub": "user:uuid", "scope": "metrics:read", "roles": ["viewer"],
  "exp": 1700000000, "org_id": "org-uuid" }

Response 200 (inactive):
{ "active": false }
```

### 7.5 Token Revocation

```
POST /oauth/revoke
Authorization: Bearer <token>

{ "token": "eyJ...", "token_type_hint": "access_token" }

Response 200: (always, per RFC 7009)
```

## 8. Threat Model

### 8.1 Threat Categories

| # | Threat                          | Impact       | Mitigation                                                    |
|---|---------------------------------|--------------|---------------------------------------------------------------|
| T1| Token theft (XSS)              | Account takeover | httpOnly cookies for refresh; short-lived access tokens; CSP headers |
| T2| Token theft (MITM)             | Data leak    | TLS 1.3 enforced; HSTS; secure cookies; no token in URLs      |
| T3| Brute-force credentials        | Account takeover | Exponential backoff; lockout after 5 failures; CAPTCHA       |
| T4| API key leak                   | Unauthorized access | Key prefix identification; automatic rotation; scope minimization; audit logging |
| T5| Privilege escalation           | Data breach  | Least-privilege scopes; role validation at gateway + service; no self-role-assignment |
| T6| Token replay                   | Unauthorized access | jti uniqueness; short TTL; revocation deny-list; audience validation |
| T7| DDoS / rate limit bypass       | Service outage | Multi-tier rate limits; IP-based global limits; circuit breaker; WAF |
| T8| Compromised signing key        | Total forgery | HSM-stored keys; automated rotation; kid-based validation; multiple active keys |
| T9| CSRF on state-changing ops     | Unauthorized actions | SameSite cookies; CSRF tokens; Origin validation             |
| T10| Tenant isolation breach        | Cross-tenant data leak | tenant_id in JWT; enforced at service layer; row-level security |

### 8.2 Security Controls Summary

- **In Transit**: TLS 1.3 mandatory; HSTS with 1-year max-age; no mixed content
- **At Rest**: API keys hashed (SHA-256); tokens never persisted; secrets in HSM/vault
- **Signing**: RS256 with 2048-bit minimum; key rotation every 90 days; kid header required
- **Validation**: Issuer, audience, expiry, not-before, jti (no reuse), signature
- **Logging**: All auth events logged (no secrets); immutable audit trail; 90-day retention
- **Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, `Content-Security-Policy`

## 9. Gateway Request Flow

```
Incoming Request
       |
       v
[1] TLS Termination
       |
       v
[2] Rate Limit Check (IP + token)
       |-- 429 --> Reject
       |
       v
[3] Authentication (extract Bearer token / API key)
       |-- 401 --> Reject
       |
       v
[4] Token Validation (signature, expiry, issuer, audience, jti revocation)
       |-- 401 --> Reject
       |
       v
[5] RBAC Authorization (role + scope vs required permission)
       |-- 403 --> Reject
       |
       v
[6] Inject Headers (X-User-Id, X-Roles, X-Org-Id, X-Tenant-Id, X-Scopes)
       |
       v
[7] Forward to Downstream Service
       |
       v
[8] Log + Metrics
```