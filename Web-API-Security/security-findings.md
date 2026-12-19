# Security Findings Register — SecureCloud SaaS Platform

> **Document ID:** `SC-WEB-003` | **Version:** `1.0`  
> **Related:** [web-security-assessment.md](web-security-assessment.md) | [api-security-assessment.md](api-security-assessment.md) | [risk-register.md](../Threat-Model/risk-register.md)

> [!WARNING]
> **Integrity & Honesty Declaration:** None of the items listed below are claimed as *verified, exploited vulnerabilities* on a live system. Because this project evaluates a **fictional SaaS reference architecture (`SecureCloud SaaS Platform`)** with local lab tests pending manual execution, every entry below represents a **Design-Review Assessment Item / Verification-Pending Finding** whose status must only change to `Confirmed` or `Passed / Mitigated` after authorized local testing produces real evidence inside [`evidence/`](evidence/README.md).

---

## 1. Findings Summary Table

| Finding ID | Title | Severity (If Present) | OWASP | Status | Linked Test |
| --- | --- | --- | --- | --- | --- |
| `FND-01` | Potential Broken Object-Level Authorization (BOLA/IDOR) on Tenant APIs | **Critical** | `A01:2021` / `API1:2023` | Verification Pending | `TC-02`, `TC-05` |
| `FND-02` | Potential Broken Function-Level Authorization (BFLA) on Admin Endpoints | **High** | `A01:2021` / `API5:2023` | Verification Pending | `TC-02`, `TC-05` |
| `FND-03` | Absence of Phishing-Resistant MFA & Lockout Risk on Login Endpoints | **Critical** | `A07:2021` / `API2:2023` | Design Gap — Pending Verification | `TC-01` |
| `FND-04` | Potential SQL Injection Risk in Search, Filter & Reporting Queries | **High** | `A03:2021` | Verification Pending | `TC-03` |
| `FND-05` | Potential Cross-Site Scripting (XSS) via Unencoded Inputs or Rich Text | **High** | `A03:2021` | Verification Pending | `TC-04` |
| `FND-06` | Potential Token Storage & Missing Session Revocation Risk | **High** | `A07:2021` / `A02:2021` | Verification Pending | `TC-06` |
| `FND-07` | Missing or Permissive HTTP Security Headers & CORS Policy | **Medium** | `A05:2021` / `API8:2023` | Verification Pending | `TC-07` |
| `FND-08` | Lack of Granular API Rate Limiting & Brute-Force Throttling | **High** | `A04:2021` / `API4:2023` | Verification Pending | `TC-08` |
| `FND-09` | Risk of Hardcoded Secrets or Long-Lived Static Cloud Credentials | **Critical** | `A02:2021` | Design Control Required | CI Scan Pending |
| `FND-10` | Unvalidated File Uploads & Potential Malware / Execution Risk | **High** | `A04:2021` / `A08:2021` | Design Control Required | Upload Test Pending |
| `FND-11` | Potential Server-Side Request Forgery (SSRF) on URL Import Features | **High** | `A10:2021` / `API7:2023` | Design Control Required | Lab Check Pending |
| `FND-12` | Insufficient Centralized Audit Logging & Correlation Coverage | **High** | `A09:2021` | Design Gap — Pending SIEM Lab | Wazuh Lab Pending |

---

## 2. Detailed Finding Specifications

### `FND-01` — Potential Broken Object-Level Authorization (BOLA/IDOR)
- **Vulnerability Description:** REST endpoints accepting tenant or document identifiers (e.g., `/api/v1/tenants/{tid}/documents/{docId}`) could leak cross-tenant data if ownership is checked only in the frontend UI or assumed from the URL path.
- **Severity:** **Critical** (`RSK-01`)
- **Affected Component:** `CMP-06` Authorization Service (PDP), `CMP-07` REST API Backend, `CMP-08` PostgreSQL
- **Security Impact:** Cross-tenant exposure of confidential customer documents, PII, and billing metadata; GDPR/SOC 2 breach notification liability.
- **Evidence Required:** Postman/ZAP request-response logs comparing `userA` requesting `userB`'s object ID (`evidence/TC-05-api-authorization.png`), plus unit/integration tests verifying `403`/`404` responses and PostgreSQL RLS enforcement.
- **Recommended Remediation:** Enforce PDP authorization check on every ID-referenced request, derive `tenant_id` from the verified JWT (never trusting client payload alone), use UUIDv4 IDs, and enable PostgreSQL RLS.

### `FND-02` — Potential Broken Function-Level Authorization (BFLA)
- **Vulnerability Description:** Administrative endpoints (`/api/v1/admin/*`) or state-changing HTTP verbs (`PUT`/`DELETE`) could be invoked by lower-privileged roles (`ROL-05`) if server-side RBAC checks are missing or inconsistent.
- **Severity:** **High** (`RSK-02`)
- **Affected Component:** `CMP-04` API Gateway, `CMP-06` Authorization Service, `CMP-07` REST API Backend
- **Security Impact:** Unauthorized role assignments, account deletion, bulk data export, or full platform administrative takeover.
- **Evidence Required:** Postman capture showing HTTP status code when a `ROL-05` token calls an admin route (`evidence/TC-05-api-authorization.png`).
- **Recommended Remediation:** Enforce deny-by-default RBAC middleware mapped to every route/method in OpenAPI, use strict DTO allowlists to block mass assignment of `role`, and log all denials (`EVT-07`).

### `FND-03` — Absence of MFA & Brute-Force Lockout Risk
- **Vulnerability Description:** Password-only authentication without phishing-resistant MFA, breached-password screening, or progressive lockout leaves accounts exposed to credential stuffing and password spraying.
- **Severity:** **Critical** (`RSK-04`)
- **Affected Component:** `CMP-05` Authentication Service (IdP), `EP-01` Login / Reset endpoints
- **Security Impact:** Account takeover, unauthorized admin escalation, customer data theft, reputational damage.
- **Evidence Required:** Login attempt response logs, lockout/429 evidence (`evidence/TC-01-auth-security.png`), and MFA enrollment verification screenshot.
- **Recommended Remediation:** Enforce mandatory MFA (WebAuthn/FIDO2 for privileged roles, TOTP/WebAuthn for standard users), Argon2id password hashing, breached-password checks, generic errors, and lockout after ≥5 consecutive failures.

### `FND-04` — Potential SQL Injection Risk
- **Vulnerability Description:** Concatenating untrusted input into SQL queries within search, sort, or report endpoints can enable attackers to bypass filters, extract hashes, or tamper with multi-tenant records.
- **Severity:** **High** (`RSK-03`)
- **Affected Component:** `CMP-07` REST API Backend, `CMP-08` PostgreSQL
- **Security Impact:** Full database confidentiality/integrity compromise across tenants.
- **Evidence Required:** ZAP active scan result and safe probe request/response screenshot (`evidence/TC-03-sql-injection.png`) plus SAST code review confirming parameterized queries.
- **Recommended Remediation:** Use prepared statements/parameterized ORM queries exclusively, allowlist `ORDER BY` identifiers, apply least-privilege DB credentials, and deploy WAF SQLi rules.

### `FND-05` — Potential Cross-Site Scripting (XSS)
- **Vulnerability Description:** Unencoded rendering of user-supplied text (comments, filenames, profile fields, query strings) allows injected scripts to execute inside authenticated users' browser sessions.
- **Severity:** **High** (`RSK-08`)
- **Affected Component:** `CMP-03` Web Frontend (SPA), `CMP-07` REST API Backend
- **Security Impact:** Session abuse, CSRF bypass, unauthorized user actions, credential phishing overlays.
- **Evidence Required:** Browser DevTools DOM/Console check showing escaped rendering and CSP enforcement (`evidence/TC-04-xss-testing.png`).
- **Recommended Remediation:** Apply context-aware output encoding, sanitize rich text with DOMPurify, enforce strict CSP without `'unsafe-inline'`, and ban dangerous DOM sinks.

### `FND-06` — Potential Session & Token Security Weakness
- **Vulnerability Description:** Storing JWTs in `localStorage`, omitting `HttpOnly`/`Secure`/`SameSite` cookie attributes, using overly long token lifetimes, or failing to revoke tokens on logout increases token theft and replay risk.
- **Severity:** **High** (`RSK-05`)
- **Affected Component:** `CMP-01` Browser, `CMP-05` AuthN Service, `CMP-09` Redis
- **Security Impact:** Persistent session hijacking even after a user clicks Logout or changes passwords.
- **Evidence Required:** Browser DevTools cookie/storage screenshot (`evidence/TC-06-session-security.png`), post-logout token replay result, and Wireshark loopback capture (`evidence/WS-01-wireshark-tls-capture.png`).
- **Recommended Remediation:** Store refresh tokens in `HttpOnly; Secure; SameSite=Strict` cookies, keep access JWT TTL ≤15 minutes, sign with `RS256`/`ES256`, and maintain a Redis JTI revocation list.

### `FND-07` — Missing or Permissive HTTP Security Headers
- **Vulnerability Description:** Missing `HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, or overly permissive CORS (`*`) reduces browser-side defense-in-depth and may expose version banners.
- **Severity:** **Medium** (`RSK-08`, `RSK-09`)
- **Affected Component:** `CMP-02` WAF/CDN, `CMP-03` Web Frontend, `CMP-04` API Gateway
- **Security Impact:** Increased exposure to clickjacking, MIME sniffing, SSL stripping, and cross-origin data leaks.
- **Evidence Required:** ZAP Passive Scan HTML report (`evidence/ZAP-01-juiceshop-baseline.html`) and DevTools header screenshot (`evidence/TC-07-security-headers.png`).
- **Recommended Remediation:** Enforce standardized hardened response headers at the CDN/WAF and API Gateway, remove `Server`/`X-Powered-By` headers, and maintain an explicit CORS allowlist.

### `FND-08` — Lack of Granular Rate Limiting
- **Vulnerability Description:** Absence of per-IP, per-user, and per-tenant throttling on login, password reset, search, and export endpoints permits automated brute force, enumeration, and DoS.
- **Severity:** **High** (`RSK-10`)
- **Affected Component:** `CMP-02` WAF, `CMP-04` API Gateway, `CMP-09` Redis
- **Security Impact:** Successful credential stuffing, API scraping, service unavailability, elevated cloud spend.
- **Evidence Required:** Postman Collection Runner status-code summary verifying `429 Too Many Requests` (`evidence/TC-08-rate-limiting.png`).
- **Recommended Remediation:** Enforce Redis-backed sliding-window/token-bucket throttling (`5/min` on auth, `120/min` on API, `10/hr` on exports) with `Retry-After` headers and WAF bot protection.

### `FND-09` — Hardcoded Secrets or Static Credentials Risk
- **Vulnerability Description:** Storing API keys, DB passwords, JWT private keys, or cloud credentials in source code, `.env` commits, or container images enables rapid compromise if code leaks.
- **Severity:** **Critical** (`RSK-06`)
- **Affected Component:** Source repo, CI/CD, `CMP-07` Backend, `CMP-10` KMS/Secrets Manager
- **Security Impact:** Complete database, cloud storage, or token-signing compromise.
- **Evidence Required:** Output of automated secret scanner (e.g., Gitleaks/TruffleHog) against repository confirming zero secrets committed.
- **Recommended Remediation:** Store all secrets exclusively in Cloud Secrets Manager / Vault, migrate workloads to short-lived IAM roles, enable pre-commit & CI secret scanning, and rotate keys every 90 days.

### `FND-10` — Unvalidated File Upload Risk
- **Vulnerability Description:** Accepting arbitrary uploaded files without MIME/magic-byte checks, size limits, malware scanning, or non-executable serving could enable malware hosting, stored XSS, or worker DoS.
- **Severity:** **High** (`RSK-11`)
- **Affected Component:** `EP-04` Upload endpoint, `WORKER` Scanner, `CMP-10` Object Storage
- **Security Impact:** Distribution of malware to customers, XSS via SVG/HTML uploads, disk/memory exhaustion.
- **Evidence Required:** Controlled test with benign EICAR test string and mismatched MIME file (`.png` containing text) against local/staging upload handler.
- **Recommended Remediation:** Enforce extension allowlist, magic-byte inspection, 25 MB limit, quarantine bucket, async AV scan, UUID object renaming, and `Content-Disposition: attachment` delivery.

### `FND-11` — Potential Server-Side Request Forgery (SSRF)
- **Vulnerability Description:** Server-side features that fetch external URLs (document imports, webhook tests, image previews) could be abused to query internal RFC1918 hosts or cloud metadata services.
- **Severity:** **High** (`RSK-07`)
- **Affected Component:** `CMP-07` REST API Backend, `TB-05` Cloud egress
- **Security Impact:** Cloud IAM temporary credential theft and internal network reconnaissance.
- **Evidence Required:** Architecture review of egress rules + controlled test verifying internal/link-local addresses are denied.
- **Recommended Remediation:** Require IMDSv2, block private/link-local CIDRs via egress firewall, allowlist external domains, parse URLs strictly, and disable HTTP redirects.

### `FND-12` — Insufficient Centralized Logging & Detection
- **Vulnerability Description:** Incomplete logging of authentication, RBAC changes, unauthorized API calls, DB errors, and uploads prevents timely detection and forensic investigation.
- **Severity:** **High** (`RSK-12`)
- **Affected Component:** `CMP-11` Log Pipeline, `CMP-12` Wazuh SIEM
- **Security Impact:** Prolonged attacker dwell time, blind spots during active intrusion, compliance failure.
- **Evidence Required:** Log ingestion verification confirming `EVT-01`–`EVT-12` reach Wazuh Indexer and trigger test alerts for `UC-01`–`UC-06`.
- **Recommended Remediation:** Implement structured JSON logging with UTC timestamps and PII masking, ship via one-way mTLS to isolated Wazuh SIEM (`TB-06`), enable WORM retention (365 days), and deploy correlation rules.
