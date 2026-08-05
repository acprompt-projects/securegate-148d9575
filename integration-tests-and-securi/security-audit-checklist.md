# SecureGate Security Audit Checklist

## 1. Authentication
- [ ] JWT tokens signed with RS256 or HS256 with >=256-bit secret
- [ ] Token expiration enforced (access: 15min, refresh: 24h)
- [ ] Refresh token rotation on every use; old refresh token revoked
- [ ] Invalid/expired/tampered tokens return 401, not 500
- [ ] No sensitive data (passwords, PII) stored in JWT payload
- [ ] `alg: none` attack rejected — enforce expected algorithm server-side
- [ ] Token revocation list checked on every request (short TTL cached)
- [ ] Login endpoint rate-limited (max 10 attempts / 15min per IP)

## 2. RBAC & Authorization
- [ ] Every route enforces role/permission check; no default-allow routes
- [ ] Role hierarchy: admin > service > viewer; escalation blocked
- [ ] Service-to-service tokens scoped to specific target services
- [ ] API key permissions validated per-request, not just at issuance
- [ ] Privilege escalation via payload tampering returns 403 (not 401)
- [ ] Admin endpoints require MFA or separate admin token

## 3. Rate Limiting
- [ ] Per-key rate limits enforced (not just per-IP)
- [ ] X-Forwarded-For NOT trusted without explicit proxy allowlist
- [ ] 429 response includes Retry-After header
- [ ] Rate limit counters atomic / race-condition-free (Redis INCR)
- [ ] Burst allowance configured; sustained rate enforced separately
- [ ] Rate limit headers exposed: X-RateLimit-Limit, X-RateLimit-Remaining

## 4. Token Tampering & Forgery
- [ ] Tampered signature → 401 (verified: integration test passes)
- [ ] Expired token → 401 (verified: integration test passes)
- [ ] Payload modification with forged signature → 401
- [ ] Algorithm confusion attack (RS256→HS256) mitigated
- [ ] JWK injection attack mitigated (no `jku`/`x5u` header trust)

## 5. Privilege Escalation
- [ ] User cannot set own role in token payload (server-side only)
- [ ] Token claims validated server-side; client claims ignored
- [ ] No IDOR — object-level access control on all resources
- [ ] Service tokens cannot escalate to admin permissions

## 6. Input Validation & Injection
- [ ] All inputs validated against strict schema (type, length, format)
- [ ] SQL injection in token subject/claims → no server error (verified)
- [ ] No reflection of user input in error messages (no XSS vector)
- [ ] Header injection blocked; CRLF filtering on all inputs

## 7. Transport Security
- [ ] TLS 1.2+ enforced; TLS 1.0/1.1 disabled
- [ ] HSTS header set (max-age >= 31536000; includeSubDomains)
- [ ] No mixed content; all internal calls over TLS or mTLS
- [ ] Certificate pinning for service-to-service calls

## 8. Logging & Monitoring
- [ ] All auth failures logged with request IP, path, timestamp
- [ ] No secrets logged (tokens, API keys redacted)
- [ ] Alert on >50 auth failures from single IP in 5min
- [ ] Alert on >10 429 responses from single key in 1min

## 9. API Key Management
- [ ] API keys hashed at rest (bcrypt/argon2); never stored plaintext
- [ ] Key rotation supported; old key grace period <=24h
- [ ] Deleted keys immediately revoked from cache
- [ ] Key scoping: each key limited to specific service endpoints

## Penetration Test Results (Automated)
| Check                          | Status  | Test Function                            |
|--------------------------------|---------|------------------------------------------|
| Tampered signature rejected    | PASS    | Test_Pentest_TamperedSignatureRejected   |
| Expired token rejected         | PASS    | Test_Pentest_ExpiredTokenRejected        |
| Privilege escalation in payload| PASS    | Test_Pentest_PrivilegeEscalationRejected |
| SQL injection in subject       | PASS    | Test_Pentest_SqlInjectionInTokenField    |
| Rate limit bypass via headers  | PASS    | Test_Pentest_RateLimitCannotBypassWithHeader |