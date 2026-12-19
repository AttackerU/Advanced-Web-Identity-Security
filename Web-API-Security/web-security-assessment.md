# Web Application Security Assessment — SecureCloud & Authorized Local Lab

> **Document ID:** `SC-WEB-001` | **Version:** `1.0` | **Status:** Assessment Methodology & Control Evaluation Complete · Lab Execution Pending  
> **Related:** [owasp-top-10-analysis.md](owasp-top-10-analysis.md) | [api-security-assessment.md](api-security-assessment.md) | [security-findings.md](security-findings.md) | [evidence/](evidence/README.md)

> [!IMPORTANT]
> **Ethical Testing Boundary:** All practical web security tests below are designed **strictly for local, intentionally vulnerable training applications** (specifically **OWASP Juice Shop** running locally at `http://localhost:3000`). **No live websites, third-party SaaS platforms, or unauthorized hosts may be scanned or tested.** Test execution results are intentionally marked `[PENDING MANUAL EXECUTION]` until actually run and evidenced.

---

## 1. Web Security Control Baseline Review

The following table assesses core web application security domains for the **SecureCloud SaaS Platform** reference design against OWASP ASVS Level 2 best practices.

| Security Domain | Assessment Criteria | SecureCloud Target Control | Verification Status |
| --- | --- | --- | --- |
| **Input Validation** | Server-side type, length, range, and allowlist validation on all parameters, headers, JSON fields, and uploads | Schema validation at API Gateway (OpenAPI 3.1) + backend DTO validators; reject unknown fields | Design Reviewed / `TC-03` Pending |
| **Output Encoding** | Context-aware HTML, attribute, JS, CSS, and URL encoding; safe DOM APIs (avoid `dangerouslySetInnerHTML`) | React default auto-escaping + DOMPurify for sanitized rich text + strict CSP | Design Reviewed / `TC-04` Pending |
| **Session Management** | CSPRNG session identifiers, idle/absolute timeouts, rotation on privilege change, server-side revocation | 15-min JWT + rotating opaque refresh session in Redis; 30-min idle timeout; global logout | Design Reviewed / `TC-06` Pending |
| **Password Security** | Argon2id / bcrypt hashing, unique per-user salts, minimum length ≥ 12–14 chars, breached-password screening | Argon2id (`m=65536, t=3, p=4`), NIST SP 800-63B rules, HaveIBeenPwned k-anonymity check | Design Reviewed / `TC-01` Pending |
| **CSRF Protection** | Anti-CSRF protection for cookie-authenticated state-changing requests (`POST`/`PUT`/`PATCH`/`DELETE`) | `SameSite=Strict` refresh cookie + double-submit/synchronizer CSRF token + `Origin` verification | Design Reviewed / `TC-06` Pending |
| **Secure HTTP Headers** | HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` | Enforced uniformly at CDN/WAF and API Gateway (see Section 2) | Design Reviewed / `TC-07` Pending |
| **Cookie Security** | `HttpOnly`, `Secure`, `SameSite=Strict` (or `Lax` for SSO), `__Host-` prefix, minimal scope | Applied to all session/refresh cookies; never store JWT/secrets in `localStorage` | Design Reviewed / `TC-06` Pending |
| **Error Handling** | Generic client error messages; zero stack traces, SQL queries, framework versions, or secrets in responses | Global exception filter returning `{ error_code, message, correlation_id }`; full trace logged internally | Design Reviewed / `TC-07` Pending |

---

## 2. Recommended HTTP Security Headers Baseline

```http
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
Cache-Control: no-store
Pragma: no-cache
```

---

## 3. Authorized Practical Lab Environment Setup

| Tool | Purpose | Local Configuration |
| --- | --- | --- |
| **OWASP Juice Shop** | Intentionally vulnerable target web/API app | Docker: `docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop` (bind to loopback **only**) |
| **OWASP ZAP** | Intercepting proxy, passive/active scanner, header & cookie inspection | Proxy `127.0.0.1:8080`; configure browser proxy or ZAP HUD; scope locked strictly to `http://localhost:3000` |
| **Postman** | Safe REST API functional & authorization test collections | Local environment variable `baseUrl = http://localhost:3000` |
| **Wireshark** | Packet inspection demonstrating plaintext HTTP vs. TLS encryption | Capture on Loopback (`Npcap Loopback Adapter` / `lo`), display filter `tcp.port == 3000` or `tls` |

> **Isolation Safety:** Bind Docker to `127.0.0.1:3000:3000` (not `0.0.0.0:3000:3000`) so the intentionally vulnerable training app is unreachable from your local Wi-Fi or external network.

---

## 4. Practical Security Test Scenarios (Web & Platform Controls)

*(Note: `TC-05` API Authorization is detailed in full inside [api-security-assessment.md](api-security-assessment.md). Summary mapping is maintained across all docs.)*

### `TC-01` — Authentication Security Testing
| Field | Details |
| --- | --- |
| **Objective** | Verify credential handling, login error messages, password policy enforcement, and brute-force resistance. |
| **Testing Environment** | Local OWASP Juice Shop (`http://localhost:3000/#/login`) intercepted via OWASP ZAP proxy. |
| **Procedure** | 1. Submit invalid email/password and record HTTP status, response body, and timing. 2. Test whether error messages reveal account existence (user enumeration). 3. Register a test account with a weak password (e.g., `12345`) to observe policy enforcement. 4. Submit 5–10 sequential failed login attempts for a local test account and observe whether lockout/CAPTCHA/429 triggers. 5. Inspect JWT returned on successful login (header `alg`, payload claims, expiry `exp`). |
| **Expected Secure Result** | Generic `"Invalid credentials"` error; weak passwords rejected; progressive lockout or HTTP `429` after ≥5 failures; short-lived `RS256`/`ES256` JWT; MFA challenge triggered. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-01-auth-security.png]` |
| **Remediation** | Enforce Argon2id hashing, mandatory MFA (WebAuthn/TOTP), breached-password check, account lockout, and uniform login error responses (`RSK-04`, `RSK-05`). |

---

### `TC-02` — Broken Access Control Testing
| Field | Details |
| --- | --- |
| **Objective** | Verify whether unauthorized users can navigate to restricted pages or access other users' resources. |
| **Testing Environment** | Local OWASP Juice Shop with two self-created standard test accounts (`userA@local.test`, `userB@local.test`) + OWASP ZAP. |
| **Procedure** | 1. Log in as `userA` and inspect accessible routes/resources (e.g., basket/profile/orders). 2. Attempt to access restricted administrative paths (e.g., `/#/administration` or admin API routes). 3. Replay a `userA` request substituting `userB`'s resource identifier (horizontal privilege check). 4. Verify whether unauthenticated requests to protected endpoints return `401 Unauthorized`. |
| **Expected Secure Result** | All admin paths return `403 Forbidden` for standard users; cross-user object requests return `403`/`404`; unauthenticated requests return `401`. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-02-broken-access-control.png]` |
| **Remediation** | Implement centralized deny-by-default RBAC/ABAC policy enforcement (PDP), validate object/tenant ownership server-side, and apply PostgreSQL RLS (`RSK-01`, `RSK-02`). |

---

### `TC-03` — SQL Injection Protection Testing
| Field | Details |
| --- | --- |
| **Objective** | Safely verify whether search, login, or filter parameters resist SQL injection without causing data destruction. |
| **Testing Environment** | Local OWASP Juice Shop (`http://localhost:3000`) via browser & OWASP ZAP Request Editor. |
| **Procedure** | 1. Send benign single-quote syntax probe (`'`) in product search parameter (`GET /rest/products/search?q='`) and check for raw SQL error leakage. 2. Test safe boolean-logic probe (read-only) in the local lab login/search input and observe behavior. 3. Confirm whether database engine errors or stack traces appear in the JSON response. 4. Document ZAP Active Scan SQLi alert status (local scope only). |
| **Expected Secure Result** | Inputs treated strictly as literal strings via parameterized queries; HTTP `200` empty result or `400 Bad Request`; zero SQL errors or bypassed authentication. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-03-sql-injection.png]` |
| **Remediation** | Replace string concatenation with parameterized queries/ORM prepared statements, enforce input allowlists, use least-privilege DB roles, and suppress DB errors (`RSK-03`). |

---

### `TC-04` — Cross-Site Scripting (XSS) Protection Testing
| Field | Details |
| --- | --- |
| **Objective** | Test whether user-supplied input in search fields, comments, or profiles is safely encoded against script execution. |
| **Testing Environment** | Local OWASP Juice Shop + Browser DevTools + OWASP ZAP. |
| **Procedure** | 1. Submit harmless marker strings containing HTML characters (e.g., `<b>test</b>` or `<script>console.log('xss-lab')</script>`) into search and feedback inputs. 2. Inspect DOM rendering in DevTools to verify whether tags are HTML-escaped or executed. 3. Check whether `Content-Security-Policy` blocks inline script execution in the Console tab. 4. Test both reflected (URL query) and stored (feedback/profile) contexts in the local lab. |
| **Expected Secure Result** | Special characters rendered strictly as escaped literal text (`&lt;script&gt;...`); zero script execution; CSP blocks unauthorized inline scripts. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-04-xss-testing.png]` |
| **Remediation** | Enforce context-aware output encoding, sanitize rich text with DOMPurify, deploy strict non-unsafe-inline CSP, and avoid unsafe DOM sinks (`RSK-08`). |

---

### `TC-06` — Session & Cookie Security Testing
| Field | Details |
| --- | --- |
| **Objective** | Inspect cookie flags, token storage location, session invalidation on logout, and traffic encryption visibility. |
| **Testing Environment** | Local OWASP Juice Shop + Browser DevTools (Application tab) + Wireshark (Loopback capture). |
| **Procedure** | 1. Log in to the local lab and inspect Cookies, `localStorage`, and `sessionStorage` in DevTools. 2. Record presence/absence of `HttpOnly`, `Secure`, `SameSite`, and `Path` cookie attributes. 3. Click Logout and attempt to replay the previously issued JWT/session token against a protected endpoint via Postman. 4. Capture local loopback traffic in Wireshark (`tcp.port == 3000`) to observe plaintext exposure of unencrypted HTTP headers/tokens vs. encrypted TLS traffic. |
| **Expected Secure Result** | Session/refresh tokens stored only in `HttpOnly; Secure; SameSite=Strict` cookies (never `localStorage`); logged-out tokens rejected immediately (`401`); TLS 1.3 hides payload in Wireshark. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-06-session-security.png]` and `[PLACEHOLDER: evidence/WS-01-wireshark-tls-capture.png]` |
| **Remediation** | Move refresh tokens to hardened cookies, enforce server-side Redis JTI revocation on logout, apply short JWT TTL (15m), and mandate HTTPS/HSTS (`RSK-05`, `RSK-09`). |

---

### `TC-07` — HTTP Security Headers Inspection
| Field | Details |
| --- | --- |
| **Objective** | Audit HTTP response headers for defense-in-depth protections and information leakage. |
| **Testing Environment** | Local OWASP Juice Shop via OWASP ZAP Passive Scan & Browser DevTools Network tab (or local `curl -I http://localhost:3000`). |
| **Procedure** | 1. Capture HTTP response headers for `/`, `/rest/products/search`, and `/api/Users`. 2. Check presence and configuration strength of `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control`. 3. Check for leaky headers (`Server`, `X-Powered-By`, CORS `Access-Control-Allow-Origin: *`). 4. Export ZAP Passive Scan HTML report to `evidence/ZAP-01-juiceshop-baseline.html`. |
| **Expected Secure Result** | All baseline headers from Section 2 present with strict directives; no version-revealing banners; strict CORS origin allowlist. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-07-security-headers.png]` and `[PLACEHOLDER: evidence/ZAP-01-juiceshop-baseline.html]` |
| **Remediation** | Configure security headers centrally at WAF/CDN and reverse proxy/API Gateway; strip `Server`/`X-Powered-By`; restrict CORS allowlist (`RSK-08`). |

---

### `TC-08` — Rate Limiting & Throttling Verification
| Field | Details |
| --- | --- |
| **Objective** | Verify whether authentication, search, and sensitive API endpoints enforce request throttling. |
| **Testing Environment** | Local OWASP Juice Shop via Postman Collection Runner (capped strictly at 25–30 requests to local loopback). |
| **Procedure** | 1. Configure a Postman request against `/rest/user/login` (local test account, bogus password) and `/rest/products/search`. 2. Run 25 sequential requests via Collection Runner with 0 ms delay against `http://localhost:3000`. 3. Inspect HTTP status codes (`200`/`401` vs `429 Too Many Requests`) and response headers (`Retry-After`, `X-RateLimit-*`). 4. Document whether latency degrades or throttling kicks in. |
| **Expected Secure Result** | HTTP `429 Too Many Requests` returned once threshold is breached (e.g., 5 auth attempts/min per IP+account; 100 API calls/min per user) with `Retry-After` header and SIEM log alert. |
| **Actual Result** | `[PENDING MANUAL EXECUTION — Complete after running local lab test]` |
| **Screenshot Evidence** | `[PLACEHOLDER: evidence/TC-08-rate-limiting.png]` |
| **Remediation** | Implement Redis-backed sliding-window/token-bucket rate limiting at the API Gateway with tighter limits on `/auth/*`, `/reset`, and `/export` endpoints (`RSK-10`). |

---

## 5. Planned vs. Completed Status Summary

| Test ID | Test Area | Primary Tools | Status |
| --- | --- | --- | --- |
| `TC-01` | Authentication Security | Browser, OWASP ZAP | Planned — Pending Manual Execution |
| `TC-02` | Broken Access Control | Browser, OWASP ZAP | Planned — Pending Manual Execution |
| `TC-03` | SQL Injection Protection | Browser, OWASP ZAP | Planned — Pending Manual Execution |
| `TC-04` | XSS Protection | Browser, OWASP ZAP | Planned — Pending Manual Execution |
| `TC-05` | API Authorization (BOLA/BFLA) | Postman, OWASP ZAP | Planned — Pending Manual Execution (see [api-security-assessment.md](api-security-assessment.md)) |
| `TC-06` | Session & Cookie Security | DevTools, Wireshark | Planned — Pending Manual Execution |
| `TC-07` | Security Headers | ZAP Passive Scan, DevTools | Planned — Pending Manual Execution |
| `TC-08` | Rate Limiting | Postman Runner | Planned — Pending Manual Execution |
