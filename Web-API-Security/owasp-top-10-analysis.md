# OWASP Top 10 (2021) Analysis — SecureCloud SaaS Platform

> **Document ID:** `SC-WEB-002` | **Version:** `1.0` | **Framework:** OWASP Top 10 (2021)  
> **Related:** [web-security-assessment.md](web-security-assessment.md) | [api-security-assessment.md](api-security-assessment.md) | [security-findings.md](security-findings.md)

---

## 1. Comprehensive OWASP Top 10 Mapping

| OWASP Category | Risk Description in SaaS Context | SecureCloud Affected Components | Key Preventive Controls | Linked Risks / Tests |
| --- | --- | --- | --- | --- |
| **A01:2021 — Broken Access Control** | Users bypass tenant boundaries (BOLA/IDOR), invoke admin APIs (BFLA), or escalate privileges via parameter tampering. | `CMP-04` Gateway, `CMP-06` AuthZ PDP, `CMP-07` REST API, `CMP-08` DB | Deny-by-default RBAC/ABAC PDP, UUIDv4 object IDs, PostgreSQL Row-Level Security (RLS), server-side checks on every route/method. | `RSK-01`, `RSK-02` / `TC-02`, `TC-05` |
| **A02:2021 — Cryptographic Failures** | Plaintext data exposure, weak password hashing (MD5/SHA-1), legacy TLS, or hardcoded encryption keys/secrets. | `CMP-05` AuthN, `CMP-08` DB, `CMP-10` KMS/Storage | TLS 1.2+/1.3 only, HSTS, Argon2id + unique salts, AES-256 SSE-KMS at rest, Secrets Manager with 90-day key rotation. | `RSK-06`, `RSK-09` / `TC-06` |
| **A03:2021 — Injection** | SQL injection, command injection, or XSS via unvalidated inputs in search, forms, filters, or file metadata. | `CMP-03` SPA, `CMP-07` REST API, `CMP-08` DB | Parameterized SQL / ORM prepared statements, allowlist validation, output encoding, DOMPurify, strict CSP, no shell exec of user data. | `RSK-03`, `RSK-08` / `TC-03`, `TC-04` |
| **A04:2021 — Insecure Design** | Missing business-logic safeguards: unlimited password resets, no tenant isolation design, unquarantined file uploads, unverified billing webhooks. | Architecture (`TB-01`–`TB-06`), `WORKER` Scanner | STRIDE threat modelling in SDLC, quarantine+AV upload flow, rate limits, HMAC-signed webhooks, defense-in-depth trust boundaries. | `RSK-11`, `RSK-14` / `TC-08` |
| **A05:2021 — Security Misconfiguration** | Missing security headers, permissive CORS (`*`), debug mode in prod, default credentials, or public cloud storage buckets. | `CMP-02` WAF, `CMP-03` SPA, `CMP-04` Gateway, `CMP-10` Cloud | Baseline HTTP security headers, strict CORS allowlist, IaC security scanning (Checkov/tfsec), Block Public Access, disable stack traces. | `RSK-08`, `RSK-09` / `TC-07` |
| **A06:2021 — Vulnerable and Outdated Components** | Unpatched npm packages, backend libraries, OS container images, or vulnerable third-party SDKs exploited via known CVEs. | `CMP-03` SPA, `CMP-07` Containers, CI/CD | Automated SBOM generation, SCA scanning (Dependabot/Trivy/OWASP Dependency-Check), pinned lockfiles, SLA-based patching. | `RSK-13` / Planned CI Gate |
| **A07:2021 — Identification and Authentication Failures** | Weak passwords, missing MFA, credential stuffing, user enumeration, insecure JWT handling, or unrevoked sessions after logout. | `CMP-05` AuthN, `CMP-09` Redis, `CMP-01` Browser | Mandatory WebAuthn/TOTP MFA, Argon2id, breached-password screening, lockout/429, PKCE, short-lived RS256 JWT + Redis JTI revocation. | `RSK-04`, `RSK-05` / `TC-01`, `TC-06` |
| **A08:2021 — Software and Data Integrity Failures** | Unsigned CI/CD artifacts, tampered external JS scripts (no SRI), insecure deserialization, or forged webhooks. | CI/CD Pipeline, `CMP-03` SPA, `EP-05` Webhooks | Signed container images (Cosign), SRI hashes, branch protection & code review, safe JSON parsers, HMAC-SHA256 webhook checks. | `RSK-13`, `RSK-14` / Planned CI Gate |
| **A09:2021 — Security Logging and Monitoring Failures** | Missing logs for auth/RBAC/API events, uncentralized tamperable logs, or lack of alerting delaying breach detection. | `CMP-11` Collector, `CMP-12` Wazuh SIEM | Structured JSON logs across all tiers, NTP UTC sync, PII redaction, write-only mTLS shipping to Wazuh WORM storage, `UC-01`–`UC-06`. | `RSK-12` / Planned SIEM Test |
| **A10:2021 — Server-Side Request Forgery (SSRF)** | Server fetches attacker-supplied URLs targeting internal services or cloud metadata (`169.254.169.254`) to steal IAM credentials. | `CMP-07` URL Import / Webhook Preview | IMDSv2 enforcement, deny-by-default egress blocking RFC1918/loopback/link-local, strict domain allowlist, disable auto-redirects. | `RSK-07` / Planned SSRF Test |

---

## 2. Priority Heatmap for SecureCloud

```mermaid
flowchart LR
    subgraph CRIT["Immediate Focus (Critical / High Likelihood)"]
        A01["A01: Broken Access Control<br/>(Multi-Tenant BOLA / BFLA)"]
        A07["A07: AuthN Failures<br/>(MFA / Credential Stuffing)"]
        A02["A02: Crypto Failures<br/>(Secrets / TLS / Storage)"]
    end
    subgraph HIGH["High Priority (Core App & Ops)"]
        A03["A03: Injection<br/>(SQLi / XSS)"]
        A09["A09: Logging & Monitoring<br/>(Wazuh SIEM Coverage)"]
        A05["A05: Misconfiguration<br/>(Headers / CORS / Buckets)"]
        A10["A10: SSRF<br/>(Metadata / Egress)"]
    end
    subgraph MED["Sustained Hardening (SDLC & Architecture)"]
        A04["A04: Insecure Design"]
        A06["A06: Outdated Components"]
        A08["A08: Integrity Failures"]
    end
    CRIT --> HIGH --> MED
```

---

## 3. Verification Note

Mapping to OWASP Top 10 (2021) indicates **assessment coverage and required controls**, not confirmed vulnerabilities in a production system. Actual verification of `A01`, `A03`, `A05`, and `A07` in the controlled local lab is documented as pending manual test cases in [web-security-assessment.md](web-security-assessment.md) and [api-security-assessment.md](api-security-assessment.md).
