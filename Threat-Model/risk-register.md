# Risk Register — SecureCloud SaaS Platform

> **Document ID:** `SC-TM-002` | **Version:** `1.0` | **Risk Matrix:** 5×5 Qualitative (Likelihood × Impact)  
> **Related:** [threat-model.md](threat-model.md) | [security-remediation-roadmap.md](../Remediation/security-remediation-roadmap.md)

---

## 1. Risk Scoring Methodology

Each risk is evaluated on its **inherent risk** (assuming baseline SaaS architecture before full defensive hardening) using a 5×5 scale (`Score = Likelihood × Impact`):

- **Likelihood (1–5):** `1` Rare · `2` Unlikely · `3` Possible · `4` Likely · `5` Almost Certain
- **Impact (1–5):** `1` Negligible · `2` Minor · `3` Moderate · `4` Major · `5` Severe / Catastrophic
- **Risk Rating Bands:**
  - **Critical (17–25):** Immediate remediation (Phase 1)
  - **High (12–16):** Urgent remediation (Phase 1–2)
  - **Medium (6–11):** Planned remediation (Phase 3–4)
  - **Low (1–5):** Routine hardening / monitor (Phase 5–6)

---

## 2. Comprehensive Risk Register (14 Risks)

| Risk ID | Threat Description | Affected Asset | STRIDE / OWASP | Likelihood | Impact | Score & Risk Level | Mitigation Strategy | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `RSK-01` | **Cross-Tenant Data Exposure (BOLA/IDOR):** Manipulated object or tenant IDs in REST requests expose another customer's documents or records. | `AST-05`, `AST-06` | `I` / `A01:2021` (`API1:2023`) | 4 (Likely) | 5 (Severe) | **20 — Critical** | Enforce server-side AuthZ PDP ownership checks on every request, adopt UUIDv4 identifiers, enable PostgreSQL Row-Level Security (RLS), and monitor `403` bursts (`UC-04`). | **P1 — Immediate** |
| `RSK-02` | **Broken Function-Level Authorization (BFLA) / Privilege Escalation:** Standard user invokes admin endpoints or manipulates role fields via mass assignment. | `AST-07`, `AST-05` | `E`, `T` / `A01:2021` (`API5:2023`) | 3 (Possible) | 5 (Severe) | **15 — High** | Deny-by-default RBAC middleware on all routes/methods, strict DTO allowlists blocking `role`/`tenant_id` binding, admin approval workflow, Wazuh `UC-02`. | **P1 — Immediate** |
| `RSK-03` | **SQL Injection in Search, Sort, or Report Endpoints:** Untrusted input concatenated into database queries enables unauthorized read/write or dump. | `AST-01`, `AST-05` | `T`, `I` / `A03:2021` | 3 (Possible) | 5 (Severe) | **15 — High** | Parameterized queries / prepared statements everywhere, allowlisted sort columns, least-privilege DB runtime account, WAF CRS rules, SAST scanning. | **P1 — Immediate** |
| `RSK-04` | **Credential Stuffing & Account Takeover (No MFA):** Compromised or reused passwords grant unauthorized access to user or admin accounts. | `AST-01`, `AST-04` | `S` / `A07:2021` | 5 (Almost Certain) | 4 (Major) | **20 — Critical** | Enforce mandatory MFA (WebAuthn/TOTP), Argon2id password hashing, breached-password check, progressive lockout, device anomalies, Wazuh `UC-01` & `UC-03`. | **P1 — Immediate** |
| `RSK-05` | **Weak / Forged JWT & Session Management:** Predictable signing secrets, missing algorithm checks, long-lived tokens, or `localStorage` token theft. | `AST-03`, `AST-04` | `S`, `I` / `A07:2021` | 3 (Possible) | 5 (Severe) | **15 — High** | RS256/ES256 signing via KMS, strict `alg`/`iss`/`aud`/`exp` validation, 15-min access TTL, rotating refresh cookie (`HttpOnly; Secure; SameSite=Strict`), JTI revocation. | **P1 — Immediate** |
| `RSK-06` | **Hardcoded Secrets or Static Cloud Credentials:** API keys, DB passwords, or encryption keys committed to source repositories or container images. | `AST-03`, `AST-12` | `I`, `E` / `A02:2021` | 4 (Likely) | 5 (Severe) | **20 — Critical** | Secret scanning pre-commit & CI (Gitleaks/TruffleHog), migrate to Cloud Secrets Manager & short-lived IAM workload roles, automated 90-day key rotation. | **P1 — Immediate** |
| `RSK-07` | **Server-Side Request Forgery (SSRF) via URL Import/Webhook:** Attacker supplies internal/metadata URLs to extract IAM credentials or scan VPC hosts. | `AST-12`, `AST-06` | `I` / `A10:2021` | 3 (Possible) | 5 (Severe) | **15 — High** | Enforce IMDSv2, block RFC1918/loopback/link-local egress at network layer, strict hostname allowlist, disable HTTP redirects during server fetch. | **P2 — High** |
| `RSK-08` | **Cross-Site Scripting (XSS) & Missing Security Headers:** Stored/reflected malicious scripts execute in victim browsers, abusing session state. | `AST-04`, `AST-05` | `T`, `I` / `A03:2021`, `A05:2021` | 3 (Possible) | 4 (Major) | **12 — High** | Context-aware output encoding, sanitize rich text (DOMPurify), deploy strict `Content-Security-Policy`, `HSTS`, `X-Content-Type-Options`, `HttpOnly` cookies. | **P2 — High** |
| `RSK-09` | **Insufficient Encryption / Misconfigured Cloud Storage:** Unencrypted backups, legacy TLS 1.0/1.1, or public Object Storage ACLs leak customer data. | `AST-05`, `AST-06` | `I` / `A02:2021`, `A05:2021` | 3 (Possible) | 5 (Severe) | **15 — High** | Enforce TLS 1.2+ / TLS 1.3 only, AES-256 SSE-KMS encryption at rest, Block Public Access policies, automated CSPM drift checks. | **P2 — High** |
| `RSK-10` | **API Abuse, Lack of Rate Limiting & Resource Exhaustion:** Automated scraping, credential spraying, or heavy export queries degrade availability. | `AST-10`, `AST-05` | `D`, `I` / `API4:2023` | 4 (Likely) | 3 (Moderate) | **12 — High** | API Gateway + Redis token-bucket throttling (per-IP, per-user, per-tenant), max pagination caps, query timeouts, WAF bot protection. | **P2 — High** |
| `RSK-11` | **Malicious File Upload & Storage Poisoning:** Attacker uploads executable scripts, malware, or zip bombs via document attachment endpoints. | `AST-06`, `AST-10` | `T`, `D` / `A04:2021`, `A08:2021` | 3 (Possible) | 4 (Major) | **12 — High** | Quarantine staging bucket, extension allowlist + magic-byte verification, async AV scan, UUID rename, 25 MB limit, `Content-Disposition: attachment` (`UC-06`). | **P2 — High** |
| `RSK-12` | **Insufficient Security Logging & Delayed Breach Detection:** Missing auth/API/DB audit logs or tampered local logs prolong attacker dwell time. | `AST-11` | `R` / `A09:2021` | 4 (Likely) | 4 (Major) | **16 — High** | Centralize structured JSON telemetry into isolated Wazuh SIEM (`TB-06`), WORM retention (365d), correlation rules `UC-01`–`UC-06`, SOC triage SLAs. | **P2 — High** |
| `RSK-13` | **Vulnerable & Outdated Third-Party Dependencies:** Unpatched npm, backend, or OS container CVEs exploited publicly or via supply-chain compromise. | `AST-09`, `AST-10` | `T`, `E` / `A06:2021`, `A08:2021` | 4 (Likely) | 3 (Moderate) | **12 — High** | Automated SCA/SBOM generation (Dependabot, Trivy, OWASP Dependency-Check), signed container images, SRI on external assets, SLA-driven patching. | **P3 — Medium** |
| `RSK-14` | **Forged Payment Webhooks / Over-Permissive Internal Network:** Unverified webhook callbacks manipulate billing, or flat VPC enables lateral movement after breach. | `AST-08`, `AST-12` | `S`, `E` / `A04:2021`, `A08:2021` | 2 (Unlikely) | 4 (Major) | **8 — Medium** | Enforce HMAC-SHA256 webhook verification with replay protection, Zero Trust micro-segmentation, default-deny Kubernetes/VPC network policies, mTLS mesh. | **P3 — Medium** |

---

## 3. Risk Distribution Summary

| Risk Level | Count | Risk IDs | Target Resolution Window |
| --- | --- | --- | --- |
| **Critical (17–25)** | 3 | `RSK-01`, `RSK-04`, `RSK-06` | Phase 1 (Weeks 1–4) |
| **High (12–16)** | 10 | `RSK-02`, `RSK-03`, `RSK-05`, `RSK-07`, `RSK-08`, `RSK-09`, `RSK-10`, `RSK-11`, `RSK-12`, `RSK-13` | Phase 1–4 (Weeks 1–16) |
| **Medium (6–11)** | 1 | `RSK-14` | Phase 4–5 (Weeks 13–22) |
| **Low (1–5)** | 0 | — | Continuous Monitoring (Phase 6) |

---

## 4. Residual Risk Tracking Note

All scores above represent **inherent risk** prior to verified control implementation. Once remediation phases and local lab validation tests (`TC-01`–`TC-08`) are completed, **Residual Risk** should be re-scored and signed off by the Security Administrator (`ROL-02`) and Read-Only Auditor (`ROL-06`).
