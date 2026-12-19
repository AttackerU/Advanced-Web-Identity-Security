# Threat Model (STRIDE) — SecureCloud SaaS Platform

> **Document ID:** `SC-TM-001` | **Version:** `1.0` | **Methodology:** Microsoft STRIDE per Element + Data Flow Analysis  
> **Related:** [risk-register.md](risk-register.md) | [data-flow-diagram.md](../Architecture/data-flow-diagram.md) | [trust-boundaries.md](../Architecture/trust-boundaries.md)

---

## 1. Scope & Objectives

This threat model systematically evaluates **SecureCloud SaaS Platform** to identify high-value assets, threat actors, attack surfaces, entry points, architectural weaknesses, and potential business impacts prior to and alongside controlled security testing. It applies the **STRIDE** framework (**S**poofing, **T**ampering, **R**epudiation, **I**nformation Disclosure, **D**enial of Service, **E**levation of Privilege) across components and trust boundaries (`TB-01`–`TB-06`).

---

## 2. Critical Asset Inventory

| Asset ID | Asset | Description | Location | Confidentiality | Integrity | Availability |
| --- | --- | --- | --- | --- | --- | --- |
| `AST-01` | **User Credentials & Password Hashes** | Login emails, Argon2id password hashes, reset tokens | `CMP-08` PostgreSQL | Critical | Critical | High |
| `AST-02` | **MFA Secrets & Recovery Codes** | Encrypted TOTP seeds, WebAuthn public keys, backup codes | `CMP-08` + `CMP-10` KMS | Critical | Critical | High |
| `AST-03` | **JWT Signing Keys & DEKs** | RS256/ES256 private signing keys, database/blob encryption keys | `CMP-10` KMS/HSM | Critical | Critical | Critical |
| `AST-04` | **Session & Refresh Tokens** | Active browser refresh cookies, bearer JWTs, Redis JTI store | `CMP-01` / `CMP-09` | Critical | Critical | High |
| `AST-05` | **Multi-Tenant Customer PII** | Names, emails, org profiles, billing addresses, IP metadata | `CMP-08` PostgreSQL | High | High | High |
| `AST-06` | **Customer Documents & Exports** | Contracts, PDFs, workspace attachments, compliance exports | `CMP-10` Object Storage | High | High | High |
| `AST-07` | **RBAC Policies & Admin Controls** | Role mappings, tenant ownership records, admin API routes | `CMP-06` AuthZ / `CMP-08` | High | Critical | Critical |
| `AST-08` | **Billing Metadata & Webhooks** | Subscription status, customer tokens, webhook HMAC secret | `CMP-08` / `CMP-10` | High | Critical | High |
| `AST-09` | **Application Source & CI/CD** | Frontend SPA bundle, backend containers, IaC templates | Git / Container Registry | Medium | Critical | High |
| `AST-10` | **API Availability & Edge Capacity** | Public web frontend, authentication endpoints, REST APIs | `CMP-02` / `CMP-04` | Low | High | Critical |
| `AST-11` | **Security Telemetry & Audit Logs** | Auth events, API logs, DB audits, Wazuh alert history | `CMP-11` / `CMP-12` | High | Critical | High |
| `AST-12` | **Cloud Service IAM Credentials** | Workload roles, SMTP/SMS keys, private VPC endpoints | `CMP-10` Cloud IAM | Critical | Critical | Critical |

---

## 3. Threat Actor Profiles

| Actor ID | Threat Actor | Motivation | Capability | Typical Access / Entry |
| --- | --- | --- | --- | --- |
| `TA-01` | **Opportunistic External Attacker** | Financial gain, cryptomining, credential stuffing | Low–Medium (automated scanners, leaks) | Public login, APIs, outdated dependencies |
| `TA-02` | **Targeted Cybercriminal / Ransomware Group** | Data extortion, SaaS tenant compromise, fraud | High (phishing, custom exploits, pivoting) | Compromised user creds, API abuse, SSO |
| `TA-03` | **Malicious Multi-Tenant Customer** | Access competitor tenant data, bypass billing limits | Medium (authenticated API manipulation) | Valid `ROL-05` account, crafted REST IDs |
| `TA-04` | **Malicious or Negligent Insider** | Sabotage, IP theft, accidental exposure | Medium–High (internal access, secrets) | Developer/Admin privileges, CI/CD, logs |
| `TA-05` | **Supply-Chain / Dependency Attacker** | Persistent backdoor across SaaS customers | High (poisoned npm/PyPI/Docker packages) | Build pipeline, CDN scripts, third-party APIs |
| `TA-06` | **Automated Bot / Scraper Fleet** | Credential stuffing, API scraping, DDoS | Medium (distributed proxies, headless bots) | Edge WAF, `/auth/login`, search/export APIs |

---

## 4. Attack Surfaces & Entry Points

| Entry Point ID | Surface / Endpoint | Trust Boundary | Protocol | Primary Risks |
| --- | --- | --- | --- | --- |
| `EP-01` | Web Login, Registration & Password Reset (`/api/v1/auth/*`) | `TB-01` / `TB-02` | HTTPS POST | Credential stuffing, brute force, user enumeration, reset hijack |
| `EP-02` | Authenticated Tenant REST APIs (`/api/v1/tenants/{tid}/*`) | `TB-01` / `TB-03` | HTTPS JSON | BOLA/IDOR, cross-tenant leakage, mass assignment, SQLi |
| `EP-03` | Admin & RBAC Management APIs (`/api/v1/admin/*`) | `TB-01` / `TB-02` | HTTPS JSON | BFLA, privilege escalation, unauthorized role modification |
| `EP-04` | File Upload & Document Download (`/api/v1/documents/*`) | `TB-03` / `TB-05` | Multipart / HTTPS | Malicious upload, stored XSS, path traversal, SSRF preview |
| `EP-05` | Third-Party Webhooks & Callbacks (`/api/v1/webhooks/*`) | `TB-01` / `TB-03` | HTTPS POST | Forged webhook events, replay attacks, missing HMAC checks |
| `EP-06` | Public Frontend SPA & Client Storage | `TB-01` | HTTPS / Browser | Reflected/DOM XSS, CSRF, token theft from `localStorage` |
| `EP-07` | Search, Filter & Reporting Endpoints (`/api/v1/reports/*`) | `TB-03` / `TB-04` | HTTPS GET/POST | Injection, expensive query DoS, excessive data exposure |
| `EP-08` | Internal Cloud Metadata & Admin Consoles | `TB-05` / `TB-06` | Private / IAM | SSRF to metadata (`169.254.169.254`), over-privileged IAM |

---

## 5. STRIDE Threat Analysis Matrix

| Threat ID | STRIDE Category | Target Element / Flow | Threat Scenario Description | Affected Asset | Security Weakness | Potential Business Impact | Planned Mitigation |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `THR-01` | **Spoofing** | `CMP-05` AuthN (`DF-01`/`DF-04`) | Credential stuffing or password spraying impersonates legitimate SaaS users | `AST-01`, `AST-04` | Missing MFA, weak password policy, lack of rate limiting | Unauthorized account access, PII exposure, reputational harm | Mandatory MFA, Argon2id, breached-password check, IP/account throttling |
| `THR-02` | **Spoofing** | `CMP-04` API Gateway (`DF-02`) | Forged JWT (`alg: none` or weak symmetric secret) accepted by API | `AST-03`, `AST-04` | Improper JWT library validation or hardcoded HS256 secret | Full impersonation of any tenant or administrator | Enforce RS256/ES256, explicit `alg` allowlist, verify `iss`/`aud`/`exp`, KMS keys |
| `THR-03` | **Spoofing** | `EP-05` Billing Webhook | Attacker sends spoofed `invoice.paid` webhook to activate premium tier | `AST-08` | Missing HMAC signature verification or timestamp check | Direct revenue loss and unauthorized feature activation | HMAC-SHA256 verification, 5-min replay window, idempotency keys |
| `THR-04` | **Tampering** | `CMP-07` REST API (`DF-08`/`DF-10`) | Attacker manipulates SQL parameters via search/filter inputs | `AST-05`, `AST-01` | Dynamic string concatenation in SQL queries | Unauthorized read/modify/delete of multi-tenant database | Strict parameterized queries / ORM binding, input allowlists, least-priv DB role |
| `THR-05` | **Tampering** | `CMP-07` User Profile / Update API | Mass assignment injects `"role": "super_admin"` or `"tenant_id"` in PATCH payload | `AST-07` | Binding raw JSON body directly to database model | Complete platform takeover or tenant boundary bypass | Explicit DTO allowlists per endpoint, reject unknown fields |
| `THR-06` | **Tampering** | `CMP-03` Web Frontend / CDN | Compromised third-party JS dependency executes XSS to alter user actions | `AST-04`, `AST-09` | Unpinned CDN scripts, missing CSP or SRI | Session hijack, silent account changes, supply-chain breach | Subresource Integrity (SRI), strict CSP, lockfiles, SCA scanning |
| `THR-07` | **Repudiation** | `CMP-06` Admin / RBAC Actions | Privileged user changes roles or exports tenant data without audit record | `AST-11`, `AST-07` | Missing immutable structured audit logging | Inability to investigate breaches, compliance failure (SOC 2/GDPR) | Emit tamper-evident JSON logs to write-only Wazuh SIEM (`TB-06`) |
| `THR-08` | **Repudiation** | `CMP-05` Password Reset / Auth | User disputes unauthorized login or password reset occurred | `AST-01`, `AST-11` | Missing IP, user-agent, correlation ID, or UTC timestamps | Forensic dead-end and legal/dispute liability | NTP UTC sync, record actor/IP/device/request-ID on all auth events |
| `THR-09` | **Information Disclosure** | `CMP-07` Document API (`DF-09`/`DF-10`) | Authenticated user swaps `documentId`/`tenantId` in URL (BOLA/IDOR) to read another tenant's file | `AST-05`, `AST-06` | Missing object-level ownership check & missing DB RLS | Severe cross-tenant data breach, regulatory fines | PDP ownership checks + UUIDv4 IDs + PostgreSQL Row-Level Security |
| `THR-10` | **Information Disclosure** | `CMP-07` Error Responses & Logs | Stack traces, SQL errors, or tokens leak in HTTP 500 responses or app logs | `AST-01`, `AST-12` | Verbose production error handling, unredacted payload logs | Accelerated exploitation, secret/PII leakage | Generic error DTOs with correlation ID, log PII/secret redaction filter |
| `THR-11` | **Information Disclosure** | `CMP-08` / `CMP-10` Data Stores | Unencrypted DB snapshot or misconfigured public Object Storage bucket exposed | `AST-05`, `AST-06` | Missing SSE-KMS, public bucket ACL, static creds | Bulk exposure of all tenant records and documents | Block public access by default, AES-256 KMS encryption, CSPM drift alerts |
| `THR-12` | **Information Disclosure** | `CMP-07` URL Import / Preview | Server-Side Request Forgery (SSRF) fetches cloud metadata endpoint for IAM creds | `AST-12` | Unvalidated user-supplied URL fetched server-side | Cloud account takeover via temporary IAM credentials | IMDSv2 enforcement, egress firewall blocking RFC1918/link-local, URL allowlist |
| `THR-13` | **Denial of Service** | `CMP-02` / `CMP-04` Public APIs | Unthrottled login/search/export requests exhaust DB or CPU resources | `AST-10` | Missing per-IP/per-tenant rate limits & pagination caps | Service outage, SLA breach, elevated cloud bills | WAF throttling, Redis token-bucket rate limiting, max page size, query timeouts |
| `THR-14` | **Denial of Service** | `CMP-07` / `WORKER` File Upload | Oversized or zip-bomb uploads exhaust worker disk and memory | `AST-10`, `AST-06` | No upload size cap, streaming limits, or decompression guards | Pipeline starvation blocking legitimate uploads | Strict 25 MB limit, MIME/magic-byte check, sandboxed async scanner timeouts |
| `THR-15` | **Denial of Service** | `CMP-11` / `CMP-12` SIEM Pipeline | Log flooding or unbuffered burst drops critical security alerts | `AST-11` | Lack of ingestion quotas, backpressure, or queue buffers | Blind spots during active intrusion | Log deduplication, rate quotas per source, Kafka/buffer queue, health alerts |
| `THR-16` | **Elevation of Privilege** | `EP-03` Admin API (`/api/v1/admin/*`) | Standard User (`ROL-05`) invokes admin function via hidden endpoint or HTTP verb tampering | `AST-07`, `AST-05` | UI-only hiding without server-side RBAC enforcement (BFLA) | Full administrative control across tenants | Deny-by-default server-side PDP checks on every route and HTTP method |
| `THR-17` | **Elevation of Privilege** | `CMP-07` Container / Cloud Role | Exploited microservice uses over-privileged IAM role to access all secrets/tables | `AST-12`, `AST-03` | Shared wildcard (`*`) IAM policy across services | Lateral movement and total cloud environment compromise | Per-service least-privilege IAM roles, non-root containers, micro-segmentation |
| `THR-18` | **Elevation of Privilege** | `CMP-08` Legacy Support / Debug | Forgotten admin/debug route or default service account allows bypassing auth | `AST-07`, `AST-01` | Insecure defaults, missing attack-surface inventory | Silent backdoor bypassing MFA and RBAC | Disable debug in prod, automated OpenAPI route audit, PAM for admin tasks |

---

## 6. STRIDE Coverage Summary

| STRIDE Category | Threat IDs | Count | Highest Inherent Risk | Primary Defensive Layer |
| --- | --- | --- | --- | --- |
| **S** — Spoofing | `THR-01`, `THR-02`, `THR-03` | 3 | Critical | AuthN Service, MFA, PKCE, Asymmetric JWT, HMAC |
| **T** — Tampering | `THR-04`, `THR-05`, `THR-06` | 3 | Critical | Prepared SQL, DTO Allowlists, SRI, CSP, SCA |
| **R** — Repudiation | `THR-07`, `THR-08` | 2 | High | Structured Audit Logging, NTP UTC, WORM Wazuh |
| **I** — Information Disclosure | `THR-09`, `THR-10`, `THR-11`, `THR-12` | 4 | Critical | PDP + Postgres RLS, KMS, IMDSv2, Error Scrubbing |
| **D** — Denial of Service | `THR-13`, `THR-14`, `THR-15` | 3 | High | WAF, Redis Rate Limiting, Quotas, Buffer Queues |
| **E** — Elevation of Privilege | `THR-16`, `THR-17`, `THR-18` | 3 | Critical | Server-Side RBAC/ABAC, Least-Priv IAM, Hardening |

---

## 7. Prioritized Attack Path Scenarios

### Attack Path A — Cross-Tenant Data Exfiltration (BOLA + Missing RLS)
1. Attacker registers a valid free trial tenant (`TA-03`, `ROL-05`).
2. Attacker observes `GET /api/v1/documents/1042` returning their own file.
3. Attacker iterates IDs (`1041`, `1043`, ...) without triggering rate limits (`THR-13`).
4. If the API lacks object-level ownership checks (`THR-09`), another customer's contract is returned.
5. **Defense-in-Depth Break Points:** API Gateway rate limit + AuthZ PDP check + UUIDv4 non-sequential IDs + PostgreSQL RLS + Wazuh `UC-04` alert.

### Attack Path B — Credential Stuffing to Admin Takeover
1. Automated bot (`TA-06`) replays leaked email/password pairs against `/api/v1/auth/login` (`THR-01`).
2. Valid credentials are obtained for an Application Administrator (`ROL-03`).
3. Without MFA or anomalous-login detection, the attacker accesses `/api/v1/admin/users` and promotes a secondary account (`THR-16`).
4. **Defense-in-Depth Break Points:** WAF bot/rate limits + breached-password block + mandatory WebAuthn/TOTP MFA + PAM approval + Wazuh `UC-01`, `UC-02`, and `UC-03` correlation alerts.
