# API Security Assessment — REST API Controls & Test Plan

> **Document ID:** `SC-API-001` | **Version:** `1.0` | **Reference Standards:** OWASP API Security Top 10 (2023) & REST Security Cheat Sheet  
> **Related:** [web-security-assessment.md](web-security-assessment.md) | [owasp-top-10-analysis.md](owasp-top-10-analysis.md) | [security-findings.md](security-findings.md)

---

## 1. API Security Assessment Checklist (SecureCloud REST APIs)

| Control Area | Assessment Objective | SecureCloud Target Control | Risk Ref |
| --- | --- | --- | --- |
| **Authentication** | Every non-public route requires verifiable identity | OAuth 2.0 / OIDC Bearer JWT (15m TTL) validated at Gateway + backend | `RSK-04`, `RSK-05` |
| **Authorization (RBAC/ABAC)** | Default-deny permissions per role and tenant | Centralized Authorization Service (PDP) evaluating subject, role, tenant, action | `RSK-02` |
| **Object-Level Authorization (BOLA)** | Prevent User A from accessing User B or Tenant B objects | Mandatory `tenant_id` & owner check on every ID-referenced resource + Postgres RLS | `RSK-01` |
| **Function-Level Authorization (BFLA)** | Prevent standard users from invoking admin endpoints/methods | Explicit route-to-role matrix enforced server-side across all HTTP verbs | `RSK-02` |
| **Rate Limiting & Quotas** | Prevent brute-force, scraping, and resource exhaustion | Redis token-bucket: Auth `5/min`, General `120/min`, Export `10/hr` | `RSK-10` |
| **Input & Request Validation** | Reject unexpected fields, wrong types, oversized bodies | OpenAPI 3.1 schema validation, max body `1 MB` (JSON) / `25 MB` (upload), strict DTOs | `RSK-03`, `RSK-11` |
| **Response Validation & Filtering** | Prevent Excessive Data Exposure (leaking hashes, internal IDs) | Explicit output DTO serializers; never return raw ORM/DB entity objects | `RSK-01`, `RSK-09` |
| **Secure Error Handling** | Avoid exposing stack traces, SQL errors, or debug details | RFC 7807 Problem Details JSON with `trace_id`; internal details logged only | `RSK-08`, `RSK-12` |
| **API Logging & Monitoring** | Enable forensic audit and anomaly detection | Log timestamp, `sub`, `tenant_id`, IP, method, route, status, latency, `trace_id` (redact secrets) | `RSK-12` |
| **Token Security** | Protect JWT signing, lifetime, rotation, and revocation | `RS256`/`ES256` keys in KMS, `jti` revocation list in Redis, rotating refresh cookies | `RSK-05` |
| **HTTPS / TLS Enforcement** | Prevent plaintext interception and downgrade attacks | TLS 1.2+/1.3 only, HSTS preload, redirect/reject plain HTTP on API edge | `RSK-09` |

---

## 2. Example SecureCloud REST API Endpoint Inventory

| Method | Endpoint | Allowed Roles | Key Security Controls |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/login` | Public (anonymous) | Rate limit (`5/min`), Argon2id, generic errors, MFA challenge |
| `POST` | `/api/v1/auth/mfa/verify` | Pre-auth challenge | TOTP/WebAuthn verification, single-use challenge TTL (3 min) |
| `POST` | `/api/v1/auth/refresh` | Authenticated cookie | Rotating opaque refresh token, reuse detection revokes family |
| `POST` | `/api/v1/auth/logout` | Any authenticated | Adds `jti` to Redis revocation list, clears cookie |
| `GET` | `/api/v1/tenants/{tid}/documents` | `ROL-03`, `ROL-04`, `ROL-05`, `ROL-06` | Tenant scope check, pagination cap (`max=100`), RLS binding |
| `GET` | `/api/v1/tenants/{tid}/documents/{docId}` | Owner / Authorized Tenant Member | BOLA PDP check, UUIDv4 ID, sanitized DTO response |
| `POST` | `/api/v1/tenants/{tid}/documents` | `ROL-03`, `ROL-05` | Size/MIME limit, quarantine scan, `tenant_id` derived from JWT |
| `DELETE` | `/api/v1/tenants/{tid}/documents/{docId}` | `ROL-03` or Owner | Soft delete + immutable audit event (`EVT-11`) |
| `PATCH` | `/api/v1/users/me` | Any authenticated | Explicit DTO allowlist (`displayName` only; rejects `role`, `tenant_id`) |
| `GET` | `/api/v1/admin/users` | `ROL-01`, `ROL-02`, `ROL-03`, `ROL-06` | BFLA guard, MFA step-up required, read audit logged |
| `PUT` | `/api/v1/admin/users/{id}/role` | `ROL-01`, `ROL-02` | Dual approval for `ROL-01`, emits critical `EVT-06` alert |
| `POST` | `/api/v1/webhooks/billing` | Signed Provider Only | HMAC-SHA256 signature + 5-min timestamp + idempotency key |

---

## 3. OWASP API Security Top 10 (2023) Alignment

| API Top 10 Risk | SecureCloud Exposure Area | Mitigation Summary |
| --- | --- | --- |
| `API1:2023` Broken Object Level Authorization | `/tenants/{tid}/documents/{docId}` | PDP ownership checks + PostgreSQL RLS + UUIDv4 IDs |
| `API2:2023` Broken Authentication | `/auth/login`, JWT validation | MFA, PKCE, asymmetric JWT, KMS keys, JTI revocation |
| `API3:2023` Broken Object Property Level Auth | `PATCH /users/me`, `GET /admin/users` | Input/output DTO allowlists preventing mass assignment & leaks |
| `API4:2023` Unrestricted Resource Consumption | `/reports/export`, `/search`, `/auth/login` | Redis rate limits, max page sizes, query timeouts, 25 MB upload cap |
| `API5:2023` Broken Function Level Authorization | `/admin/*` endpoints | Deny-by-default server-side RBAC on every route & HTTP method |
| `API6:2023` Unrestricted Access to Sensitive Flows | Account signup, password reset, trial export | Anti-automation, step-up MFA, per-account quotas |
| `API7:2023` Server-Side Request Forgery (SSRF) | URL document import / webhook preview | Egress firewall blocking private IPs, IMDSv2, allowlisted domains |
| `API8:2023` Security Misconfiguration | CORS, TLS, error traces, default routes | Strict CORS, TLS 1.3, RFC 7807 errors, automated config audits |
| `API9:2023` Improper Inventory Management | Undocumented `/v0` or debug APIs | OpenAPI 3.1 registry as source of truth; CI route-drift check |
| `API10:2023` Unsafe Consumption of APIs | Third-party email/payment/SSO responses | Strict schema validation, timeouts, circuit breakers, HMAC checks |

---

## 4. Practical API Test Scenario — `TC-05` (Postman & OWASP ZAP)

> **Target Scope:** Local **OWASP Juice Shop** (`http://localhost:3000`) **only**. Never run against production or external APIs.

### `TC-05` — API Authorization Testing (BOLA / BFLA / Mass Assignment)

| Field | Details |
| --- | --- |
| **Objective** | Verify REST API enforcement of authentication (`401`), object-level authorization (BOLA), function-level authorization (BFLA), and property-level protection (mass assignment). |
| **Testing Environment** | Local OWASP Juice Shop (`http://localhost:3000`) + Postman (with environment `baseUrl=http://localhost:3000`) + optional ZAP proxy. |
| **Procedure** | **1. Missing Token Test:** Send `GET {{baseUrl}}/api/BasketItems` without `Authorization` header. <br>**2. Tampered Token Test:** Send `GET {{baseUrl}}/api/Users` with modified JWT payload character (invalid signature). <br>**3. BOLA Test:** Authenticate as `userA` and `userB` (two local test accounts). Using `userA`'s Bearer token, request `userB`'s basket/order ID (`GET {{baseUrl}}/rest/basket/{userB_basket_id}`). <br>**4. BFLA Test:** Using standard user `userA`'s token, call an admin-scoped endpoint (e.g., `GET {{baseUrl}}/api/Users`). <br>**5. Mass Assignment Probe:** On local user registration (`POST {{baseUrl}}/api/Users`), observe whether sending `"role":"admin"` in JSON body is rejected or accepted. <br>**6. Response Leak Check:** Verify whether API JSON responses include sensitive fields (hashes, internal stack traces, or other users' emails). |
| **Expected Secure Result** | Missing/tampered JWT → `401 Unauthorized`; `userA` accessing `userB` resource → `403 Forbidden` (or `404`); standard user calling admin route → `403 Forbidden`; injected `"role":"admin"` ignored/rejected (`400`); responses contain only authorized DTO fields. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local Postman collection]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-05-api-authorization.png]` |
| **Remediation** | Enforce server-side JWT verification, centralized PDP object/function authorization, PostgreSQL RLS, strict input/output DTO allowlists, and Wazuh `UC-04` alerts (`RSK-01`, `RSK-02`, `RSK-05`). |

---

## 5. Safe Postman Test Assertions (Illustrative Template)

Use the following **non-destructive Postman test script** in your local lab to automate verification of expected secure HTTP behavior:

```javascript
// Illustrative Postman Test Script — Local OWASP Juice Shop Only
pm.test("Unauthorized or Forbidden returned for restricted endpoint", function () {
    pm.expect([401, 403, 404]).to.include(pm.response.code);
});

pm.test("No stack trace or SQL error leaked in response body", function () {
    const body = pm.response.text().toLowerCase();
    pm.expect(body).to.not.include("sql syntax");
    pm.expect(body).to.not.include("sequelizedatabaseerror");
    pm.expect(body).to.not.include("node_modules/");
});

pm.test("Security header X-Content-Type-Options is nosniff", function () {
    pm.response.to.have.header("X-Content-Type-Options", "nosniff");
});
```

---

## 6. Secure API Response & Error Example (Illustrative)

**Secure Error Response (`HTTP 403 Forbidden`):**
```json
{
  "type": "https://docs.securecloud.example/errors/forbidden",
  "title": "Access Denied",
  "status": 403,
  "detail": "You do not have permission to access the requested resource.",
  "correlation_id": "req-7f3a91c2-48bd-41e8-9c0e-2b8d19e510aa"
}
```

**Why this is safe:** Confirms denial without revealing whether another tenant's `docId` exists, leaks no SQL or internal host info, and provides a `correlation_id` for SOC investigation in Wazuh.
