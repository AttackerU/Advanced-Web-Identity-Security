# TASK 3: ADVANCED WEB, IDENTITY & SECURITY OPERATIONS ASSESSMENT

## End-to-End Security Assessment & Defensive Architecture Report — SecureCloud SaaS Platform

---

### Cover Page

| Document Metadata | Details |
| --- | --- |
| **Report Title** | Task 3 — Advanced Web, Identity & Security Operations Assessment |
| **Target Architecture** | **SecureCloud SaaS Platform** (Fictional Multi-Tenant B2B SaaS Reference Platform) |
| **Controlled Testing Lab** | OWASP Juice Shop (`http://127.0.0.1:3000` — Local Loopback Only) |
| **Document ID** | `SC-RPT-001` |
| **Version** | `1.0 — Submission Draft (Practical Lab Evidence Pending)` |
| **Assessment Date** | December 2026 |
| **Author / Role** | Cybersecurity Assessment Intern / Senior Security Engineering Deliverable |
| **Classification** | Academic / Educational Portfolio Assessment |
| **Repository Root** | [`README.md`](../README.md) |
| **Core Standards** | OWASP Top 10 (2021), OWASP API Top 10 (2023), Microsoft STRIDE, NIST SP 800-30 / 800-57 / 800-61 / 800-63B / 800-207, MITRE ATT&CK, CISA ZTMM v2.0 |

> **Academic Integrity & Ethical Notice:** No public websites or unauthorized systems were tested. No scan outputs, screenshots, vulnerabilities, or SIEM alerts have been fabricated. Design-level findings are labeled **Verification Pending**, practical test cases retain `[PENDING MANUAL EXECUTION]` fields for genuine lab evidence, and sample SIEM alerts are explicitly marked as **Synthetic Illustrative Examples**.

---

### Table of Contents

1. Cover Page
2. Executive Summary
3. Introduction and Objectives
4. Application Architecture
5. Data-Flow Diagram and Trust Boundaries
6. Threat Model (STRIDE)
7. Risk Register
8. Web Application Security Assessment
9. API Security Assessment
10. OWASP Testing Methodology and Evidence
11. Cryptography and PKI Design
12. IAM, RBAC and MFA Design
13. SOC / SIEM Architecture (Wazuh)
14. Security Events and Detection Use Cases
15. Zero Trust Security Design
16. Security Remediation Roadmap
17. Conclusion
18. References

---

## 2. Executive Summary

### 2.1 Project Purpose
This report presents a comprehensive, end-to-end **web application, REST API, identity, cryptographic, SOC/SIEM, and Zero Trust security assessment** for **SecureCloud SaaS Platform**, a fictional cloud-native multi-tenant B2B SaaS application. The objective is to bridge offensive risk analysis with enterprise-grade defensive architecture suitable for academic submission and real-world security engineering review.

### 2.2 Application Environment
SecureCloud Technologies Inc. operates a multi-tier SaaS platform serving enterprise customers with collaborative workspace management, document storage, billing subscriptions, role-based administration, and audit exports. The environment encompasses external web browsers and partner API clients, a DMZ edge (`CDN`, `WAF`, `SPA`, `API Gateway`), dedicated identity services (`AuthN`/`OIDC`, `AuthZ`/`PDP`), containerized REST microservices, isolated data stores (`PostgreSQL`, `Redis`), cloud managed services (`Object Storage`, `KMS`, `Secrets Manager`), and a segregated Security Operations zone running **Wazuh SIEM**.

### 2.3 Major Threats Identified
Through structured **Microsoft STRIDE threat modelling** across 12 critical assets (`AST-01`–`AST-12`) and 6 trust boundaries (`TB-01`–`TB-06`), **18 threat scenarios (`THR-01`–`THR-18`)** were mapped into **14 prioritized risks (`RSK-01`–`RSK-14`)**. The highest inherent risks are:
- **Cross-tenant data exposure (`RSK-01`, Critical — 20):** Broken Object-Level Authorization (BOLA/IDOR) or missing tenant isolation.
- **Credential stuffing & single-factor account takeover (`RSK-04`, Critical — 20):** Abuse of login endpoints lacking phishing-resistant MFA and rate limiting.
- **Hardcoded secrets / static cloud credentials (`RSK-06`, Critical — 20):** Exposure of API keys, DB passwords, or signing keys in source control or containers.
- **High-severity systemic risks (`RSK-02`, `03`, `05`, `07`–`13`):** Privilege escalation (BFLA), SQL injection, JWT/session abuse, SSRF, XSS, unencrypted storage, missing rate limits, malicious uploads, delayed breach detection, and outdated components.

### 2.4 Security Assessment Methodology
The assessment combined four aligned phases:
1. **Architecture & Boundary Review:** Decomposing components, data flows (`DF-01`–`DF-14`), and trust boundaries (`TB-01`–`TB-06`).
2. **STRIDE Threat Modelling & Risk Scoring:** Qualitative 5×5 likelihood × impact analysis aligned with NIST SP 800-30.
3. **OWASP Web & API Control Analysis:** Mapping controls against OWASP Top 10 (2021), OWASP API Top 10 (2023), and ASVS principles, paired with **8 authorized local lab test plans (`TC-01`–`TC-08`)** using OWASP Juice Shop, OWASP ZAP, Postman, and Wireshark.
4. **Defensive Architecture Engineering:** Designing Cryptography/PKI, IAM/RBAC/MFA, Wazuh SIEM detection engineering, and NIST SP 800-207 Zero Trust controls.

### 2.5 Key Assessment Items
Twelve assessment findings (`FND-01`–`FND-12`) were documented as **Design-Review / Verification-Pending items** rather than unverified live exploits. Critical design-verification priorities center on enforcing server-side BOLA/BFLA authorization paired with PostgreSQL Row-Level Security (RLS), eliminating any hardcoded secrets, migrating authentication to Argon2id + mandatory FIDO2/TOTP MFA, and instrumenting immutable centralized telemetry.

### 2.6 Recommended Defenses & Business Impact
Implementing the layered defenses detailed in this report delivers measurable business resilience:
- **Customer Trust & Regulatory Compliance:** Protects tenant PII and contracts, supporting SOC 2 Type II, ISO 27001, and GDPR obligations while preventing multi-tenant breach notifications.
- **Reduced Blast Radius & Dwell Time:** Zero Trust micro-segmentation and PostgreSQL RLS contain compromises, while Wazuh correlation rules (`UC-01`–`UC-06`) shrink attacker dwell time via Critical ≤15-minute triage SLAs.
- **Operational Predictability:** Phased CI/CD gates (secret scanning, SAST, SCA, container signing) prevent costly late-stage security regressions.

### 2.7 Overall Security Improvement Strategy
A pragmatic **6-Phase, 12-Month Remediation Roadmap** sequences work from immediate P1 critical fixes (`Phase 1`, Weeks 1–4) and hardened IAM/MFA (`Phase 2`, Weeks 5–8), through API/application hardening (`Phase 3`), isolated Wazuh SIEM deployment (`Phase 4`), NIST SP 800-207 Zero Trust adoption (`Phase 5`), and sustained continuous improvement (`Phase 6`).

---

## 3. Introduction and Objectives

Modern multi-tenant SaaS platforms consolidate sensitive customer data behind internet-facing web applications and RESTful APIs. Because a single authorization flaw, stolen credential, or unmonitored API endpoint can impact dozens or hundreds of enterprise tenants simultaneously, effective SaaS security requires integrating **application security**, **identity engineering**, **modern cryptography**, **real-time security operations (SOC/SIEM)**, and **Zero Trust architecture**.

### Assessment Objectives
1. Architect a realistic multi-tier SaaS reference platform (**SecureCloud SaaS Platform**) with explicit trust boundaries and security control points.
2. Conduct a formal **STRIDE threat model** and build a risk-prioritized register covering at least 10 realistic SaaS risks (14 delivered).
3. Evaluate web and REST API controls against **OWASP Top 10 (2021)** and **OWASP API Security Top 10 (2023)**.
4. Define **8 safe, reproducible practical security test procedures** targeting only local **OWASP Juice Shop**.
5. Engineer enterprise **Cryptography/PKI**, **IAM/RBAC/MFA (6 roles)**, **Wazuh SOC/SIEM (12 events, 6 detection use cases)**, and **Zero Trust** designs.
6. Provide a phased **6-phase remediation roadmap** aligning risk priorities with teams, timelines, and expected maturity gains.

### Scope Boundaries
- **In Scope:** Reference architecture, threat model, web/API security design, authorized local lab test plan, cryptography/PKI, IAM/RBAC/MFA, Wazuh SOC/SIEM, Zero Trust, and remediation planning.
- **Out of Scope:** Scanning or testing any live production website, third-party SaaS environment, or unauthorized network; fabricating test evidence or vulnerability claims.

---

## 4. Application Architecture

**SecureCloud SaaS Platform** separates presentation, API mediation, identity verification, core business logic, isolated data storage, cloud managed services, and security operations into seven logical zones.

![SecureCloud SaaS Platform Application Architecture](../Architecture/application-architecture.png)

*Figure 1: Logical multi-tier application architecture and security control points (`CP-01`–`CP-08`) for the SecureCloud SaaS Platform.*

### 4.1 Component Summary

| ID | Component | Zone | Key Responsibility | Primary Security Controls |
| --- | --- | --- | --- | --- |
| `CMP-01` | Client / Browser | Untrusted | End-user SPA & admin UI | TLS 1.3, CSP, HSTS, `HttpOnly` cookies |
| `CMP-02` | CDN / WAF / DDoS | Edge DMZ | Perimeter scrubbing & TLS termination | OWASP CRS, bot shield, geo/IP limits |
| `CMP-03` | Web Frontend (SPA) | Edge DMZ | Static React/TypeScript assets | SRI, output encoding, strict CSP |
| `CMP-04` | API Gateway | Edge DMZ | Central REST routing & throttling | JWT pre-check, OpenAPI schema, rate limit |
| `CMP-05` | AuthN Service (IdP) | Identity Tier | OIDC/OAuth 2.0, MFA, token issuance | Argon2id, WebAuthn/TOTP, PKCE, lockout |
| `CMP-06` | AuthZ Service (PDP) | Identity Tier | RBAC/ABAC policy decisions | Deny-by-default, tenant scope, audit logs |
| `CMP-07` | REST API Backend | App Compute | Core SaaS microservices + AV worker | Parameterized SQL, mTLS mesh, DTOs |
| `CMP-08` | PostgreSQL Primary | Data Tier | Relational tenant & user storage | AES-256, Row-Level Security, no public IP |
| `CMP-09` | Redis Cache / Store | Data Tier | JTI revocation & rate-limit counters | TLS + AUTH, private subnet, short TTL |
| `CMP-10` | Cloud Services | Cloud Tier | Object Storage, KMS, Secrets, Notify | SSE-KMS, IAM roles, pre-signed URLs |
| `CMP-11` | Log Collector | SecOps Tier | Structured JSON aggregation & masking | Fluent Bit / OTel, PII redaction, mTLS |
| `CMP-12` | Wazuh SIEM | SecOps Tier | Normalization, correlation, alerts | 365d WORM storage, RBAC + MFA console |

*(Full specification: [`Architecture/application-architecture.md`](../Architecture/application-architecture.md))*

---

## 5. Data-Flow Diagram and Trust Boundaries

### 5.1 Level-1 Data Flow Diagram
All platform interactions are decomposed into **14 numbered data flows (`DF-01`–`DF-14`)** crossing **6 trust boundaries (`TB-01`–`TB-06`)**.

![SecureCloud Level-1 Data Flow Diagram](../Architecture/data-flow-diagram.png)

*Figure 2: Level-1 Data Flow Diagram illustrating external entities (`E1`–`E3`), processes (`1.0`–`7.0`), data stores (`D1`–`D5`), and trust boundaries (`TB-01`–`TB-06`).*

### 5.2 Trust Boundary Controls Summary

| Boundary | Transition | Highest-Risk Exposure | Mandatory Enforcement |
| --- | --- | --- | --- |
| `TB-01` | Internet → Edge DMZ | DDoS, credential stuffing, XSS, API abuse | TLS 1.3, HSTS, WAF CRS, rate limits, CSP |
| `TB-02` | Edge DMZ → Identity Tier | Account takeover, forged JWT, auth bypass | mTLS, PKCE, Argon2id, MFA, lockout |
| `TB-03` | Edge DMZ → App Compute | BOLA, BFLA, injection, malicious upload | Gateway JWT check, OpenAPI validation, mTLS |
| `TB-04` | App Compute → Data Tier | SQLi, cross-tenant leakage, snapshot theft | Prepared SQL, PostgreSQL RLS, TLS, AES-256 |
| `TB-05` | App Compute → Cloud Tier | SSRF metadata theft, public buckets, secret leak | IMDSv2, VPC endpoints, SSE-KMS, IAM roles |
| `TB-06` | Production → SecOps SIEM | Log tampering, blind spots, deletion | One-way mTLS write-only ship, separate account |

*(Detailed DFD & flow table: [`Architecture/data-flow-diagram.md`](../Architecture/data-flow-diagram.md) and [`Architecture/trust-boundaries.md`](../Architecture/trust-boundaries.md))*

---

## 6. Threat Model (STRIDE)

The **Microsoft STRIDE** methodology was applied across all architectural elements, identifying **12 critical assets (`AST-01`–`AST-12`)**, **6 threat actor profiles (`TA-01`–`TA-06`)**, **8 attack entry points (`EP-01`–`EP-08`)**, and **18 distinct threats (`THR-01`–`THR-18`)**.

| STRIDE Category | Threat IDs | Representative Threat Scenario | Primary Defensive Layer |
| --- | --- | --- | --- |
| **Spoofing** | `THR-01`–`03` | Credential stuffing, forged JWT (`alg: none`), spoofed billing webhook | MFA, Argon2id, KMS `ES256`/`RS256` JWT, HMAC-SHA256 |
| **Tampering** | `THR-04`–`06` | SQL injection, mass assignment (`role: super_admin`), tampered JS CDN | Parameterized SQL, DTO allowlists, SRI, CSP |
| **Repudiation** | `THR-07`–`08` | Unlogged admin role edits or disputed password resets | Structured JSON logs, NTP UTC, WORM Wazuh |
| **Information Disclosure** | `THR-09`–`12` | Cross-tenant BOLA/IDOR, verbose stack traces, public buckets, SSRF | PDP + Postgres RLS, generic errors, SSE-KMS, IMDSv2 |
| **Denial of Service** | `THR-13`–`15` | API flooding, zip-bomb uploads, SIEM log pipeline saturation | WAF + Redis throttling, 25 MB cap, buffer queues |
| **Elevation of Privilege** | `THR-16`–`18` | Standard user hitting `/admin/*` (BFLA), wildcard IAM, debug routes | Deny-by-default RBAC, least-priv IAM, route audits |

*(Complete threat matrix & attack paths: [`Threat-Model/threat-model.md`](../Threat-Model/threat-model.md))*

---

## 7. Risk Register

Using a **5×5 qualitative risk matrix** (`Score = Likelihood × Impact`), **14 realistic SaaS risks** were prioritized. Three risks fall in the **Critical (17–25)** band, ten in **High (12–16)**, and one in **Medium (6–11)**.

| Risk ID | Risk Summary | Asset | L × I | Score & Level | Priority |
| --- | --- | --- | :---: | :---: | :---: |
| `RSK-01` | Cross-tenant data exposure (BOLA / IDOR) | `AST-05`, `06` | 4 × 5 | **20 — Critical** | P1 |
| `RSK-04` | Credential stuffing & ATO (missing MFA) | `AST-01`, `04` | 5 × 4 | **20 — Critical** | P1 |
| `RSK-06` | Hardcoded secrets / static cloud credentials | `AST-03`, `12` | 4 × 5 | **20 — Critical** | P1 |
| `RSK-12` | Insufficient centralized logging & detection | `AST-11` | 4 × 4 | **16 — High** | P2 |
| `RSK-02` | BFLA / unauthorized privilege escalation | `AST-07`, `05` | 3 × 5 | **15 — High** | P1 |
| `RSK-03` | SQL injection in search/report queries | `AST-01`, `05` | 3 × 5 | **15 — High** | P1 |
| `RSK-05` | Weak/forged JWT & insecure session storage | `AST-03`, `04` | 3 × 5 | **15 — High** | P1 |
| `RSK-07` | SSRF targeting internal hosts / metadata | `AST-12`, `06` | 3 × 5 | **15 — High** | P2 |
| `RSK-09` | Weak encryption / misconfigured storage ACLs | `AST-05`, `06` | 3 × 5 | **15 — High** | P2 |
| `RSK-08` | XSS & missing HTTP security headers | `AST-04`, `05` | 3 × 4 | **12 — High** | P2 |
| `RSK-10` | Missing API rate limiting & resource abuse | `AST-10`, `05` | 4 × 3 | **12 — High** | P2 |
| `RSK-11` | Malicious file uploads & malware hosting | `AST-06`, `10` | 3 × 4 | **12 — High** | P2 |
| `RSK-13` | Vulnerable / outdated third-party packages | `AST-09`, `10` | 4 × 3 | **12 — High** | P3 |
| `RSK-14` | Forged webhooks / flat internal network | `AST-08`, `12` | 2 × 4 | **8 — Medium** | P3 |

*(Full register with mitigations: [`Threat-Model/risk-register.md`](../Threat-Model/risk-register.md))*

---

## 8. Web Application Security Assessment

Web application security controls were evaluated against **OWASP Top 10 (2021)** and **OWASP ASVS Level 2** across:
- **Broken Access Control (`A01:2021`):** Enforced server-side via PDP + RLS (`FND-01`, `FND-02`).
- **Cryptographic Failures (`A02:2021`):** TLS 1.3, Argon2id, KMS-managed keys, zero hardcoded secrets (`FND-09`).
- **Injection (`A03:2021`):** Parameterized queries, context-aware output encoding, DOMPurify, strict CSP (`FND-04`, `FND-05`).
- **Insecure Design (`A04:2021`):** Upload quarantine/AV pipeline, rate quotas, threat modelling (`FND-08`, `FND-10`).
- **Security Misconfiguration (`A05:2021`):** Hardened headers (`HSTS`, `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`), strict CORS, generic errors (`FND-07`).
- **Outdated Components (`A06:2021`):** Automated SBOM, SCA (Dependabot/Trivy), SLA patching.
- **AuthN & Session Failures (`A07:2021`):** MFA, PKCE, `HttpOnly; Secure; SameSite=Strict` cookies, Redis JTI revocation (`FND-03`, `FND-06`).
- **Integrity Failures (`A08:2021`):** SRI hashes, Cosign image signing, HMAC webhooks.
- **Logging Failures (`A09:2021`):** Structured JSON telemetry to WORM Wazuh SIEM (`FND-12`).
- **SSRF (`A10:2021`):** IMDSv2, egress RFC1918/link-local blocks, URL allowlists (`FND-11`).

**Additional Web Controls Assessed:** Strict server-side input validation, React auto-escaping + DOMPurify output encoding, CSRF synchronizer/double-submit tokens with `SameSite=Strict`, NIST SP 800-63B password policies, cookie scoping (`__Host-` prefix), and RFC 7807 sanitized error handling.

*(Full details: [`Web-API-Security/web-security-assessment.md`](../Web-API-Security/web-security-assessment.md), [`owasp-top-10-analysis.md`](../Web-API-Security/owasp-top-10-analysis.md), [`security-findings.md`](../Web-API-Security/security-findings.md))*

---

## 9. API Security Assessment

REST APIs represent the highest-value target surface in SaaS architectures. SecureCloud aligns with the **OWASP API Security Top 10 (2023)** across authentication, RBAC/BFLA, BOLA/object-level authorization, property-level DTO filtering, Redis rate limiting (`5/min` auth, `120/min` general API, `10/hr` export), OpenAPI 3.1 request/response schema validation, asymmetric JWT security, HTTPS/TLS 1.3 enforcement, RFC 7807 error handling, and full correlation-ID audit logging.

Key protected endpoints include `/api/v1/auth/*` (login, MFA verify, rotating refresh, logout), `/api/v1/tenants/{tid}/documents/*` (tenant-scoped CRUD & upload quarantine), `/api/v1/users/me` (mass-assignment-protected PATCH), `/api/v1/admin/users/*` (MFA step-up + dual approval for role elevation), and `/api/v1/webhooks/billing` (HMAC-SHA256 + 5-min replay protection).

*(Full endpoint table, Postman assertions & `TC-05`: [`Web-API-Security/api-security-assessment.md`](../Web-API-Security/api-security-assessment.md))*

---

## 10. OWASP Testing Methodology and Evidence

Authorized practical verification uses four industry-standard tools scoped **strictly to local loopback (`http://127.0.0.1:3000`)**:
- **OWASP Juice Shop** (Docker bound to `127.0.0.1:3000:3000`)
- **OWASP ZAP** (intercepting proxy & passive/active scanner locked to local context)
- **Postman** (safe API authorization & bounded rate-limit collections)
- **Wireshark** (loopback packet inspection demonstrating plaintext HTTP vs. TLS)

| Test ID | Test Scenario | Tools | Expected Secure Outcome | Execution Status | Evidence Placeholder |
| --- | --- | --- | --- | --- | --- |
| `TC-01` | Authentication Security | Browser, ZAP | Generic error, MFA, lockout/`429` | Pending Manual Execution | `evidence/TC-01-auth-security.png` |
| `TC-02` | Broken Access Control | Browser, ZAP | `401`/`403` enforced on admin & cross-user routes | Pending Manual Execution | `evidence/TC-02-broken-access-control.png` |
| `TC-03` | SQL Injection Protection | Browser, ZAP | Parameterized literal handling, zero SQL errors | Pending Manual Execution | `evidence/TC-03-sql-injection.png` |
| `TC-04` | XSS Protection | Browser, ZAP | HTML-escaped output, CSP blocks inline script | Pending Manual Execution | `evidence/TC-04-xss-testing.png` |
| `TC-05` | API Authorization (BOLA/BFLA) | Postman, ZAP | `401`/`403` on tampered JWT, cross-user IDs, mass assign | Pending Manual Execution | `evidence/TC-05-api-authorization.png` |
| `TC-06` | Session & Cookie Security | DevTools, Wireshark | `HttpOnly; Secure; SameSite=Strict`, revoked on logout, TLS | Pending Manual Execution | `evidence/TC-06-session-security.png` |
| `TC-07` | HTTP Security Headers | ZAP, DevTools | `HSTS`, `CSP`, `nosniff`, `DENY`; no version leak | Pending Manual Execution | `evidence/TC-07-security-headers.png` |
| `TC-08` | Rate Limiting Verification | Postman Runner | HTTP `429` + `Retry-After` triggered cleanly | Pending Manual Execution | `evidence/TC-08-rate-limiting.png` |

*(No actual results or screenshots have been fabricated; populate [`Web-API-Security/evidence/`](../Web-API-Security/evidence/README.md) after running the local lab.)*

---

## 11. Cryptography and PKI Design

SecureCloud enforces vetted, FIPS-aligned cryptography across every data state:
- **In Transit:** **TLS 1.3** (TLS 1.2 modern ECDHE fallback) with HSTS preload at the edge; **mutual TLS (mTLS)** with 24-hour ephemeral SPIFFE workload certificates for all internal service-to-service communication.
- **At Rest:** **AES-256-GCM** envelope encryption with KMS/HSM-protected master KEKs and per-tenant SSE-KMS encryption contexts on Object Storage.
- **Passwords & Salts:** **Argon2id** (`m=65536 KiB`, `t=3`, `p=4`) with unique 16-byte CSPRNG salts (bcrypt cost ≥12 fallback), optional KMS pepper, and constant-time comparison.
- **Digital Signatures & JWTs:** Asymmetric **`ES256`/`RS256`** JWT signing keys stored inside KMS (90-day rotation), **HMAC-SHA256** webhook authentication, and **Cosign** container signing.
- **PKI Hierarchy:** Offline air-gapped Root CA signing an automated internal issuing CA for workload/DB/SIEM certificates; publicly trusted CA with ACME renewal for external TLS.
- **Secret Hygiene:** Zero hardcoded credentials in code or containers; dynamic Secrets Manager injection + pre-commit/CI `gitleaks` scanning.

*(Full specification: [`Cryptography-PKI/cryptography-pki-design.md`](../Cryptography-PKI/cryptography-pki-design.md))*

---

## 12. IAM, RBAC and MFA Design

The platform enforces **least privilege**, **RBAC + tenant ABAC**, **Separation of Duties (SoD)**, and **phishing-resistant MFA** across **6 defined roles**:

| Role ID | Role | MFA Requirement | Key Scope / SoD Constraint |
| --- | --- | --- | --- |
| `ROL-01` | Super Administrator | FIDO2 / WebAuthn | JIT elevation only (1 hr); cannot browse customer files or alter SIEM logs |
| `ROL-02` | Security Administrator | FIDO2 / WebAuthn | Manages IAM, KMS policies, WAF, Wazuh SIEM & incident response |
| `ROL-03` | Application Administrator | WebAuthn / TOTP | Tenant provisioning & app configs; no KMS/SIEM admin rights |
| `ROL-04` | Developer | WebAuthn / TOTP | Dev/staging & PR submission; **no direct production DB or secret access** |
| `ROL-05` | Standard User | TOTP / WebAuthn | Own tenant workspaces/documents only (`BOLA`/RLS enforced) |
| `ROL-06` | Read-Only Auditor | WebAuthn / TOTP | Read-only visibility across logs, policies, and compliance configs |

Additional lifecycle controls include **OAuth 2.0 + OIDC + PKCE**, NIST SP 800-63B passphrases (≥12–14 chars, breached-password screening, no arbitrary forced expiry), progressive lockout (`429` at 5 fails / 15-min soft lock at 10 fails), Joiner–Mover–Leaver workflows (<15-min offboarding revocation), Just-in-Time PAM, and quarterly access recertification.

*(Full Role-Permission Matrix: [`IAM-RBAC-MFA/identity-access-management.md`](../IAM-RBAC-MFA/identity-access-management.md))*

---

## 13. SOC / SIEM Architecture (Wazuh)

SecureCloud operates a dedicated, isolated **Wazuh SIEM** environment inside `TB-06` so compromised production servers cannot read, alter, or delete historical audit trails.

![SecureCloud SOC / SIEM Architecture](../Architecture/soc-siem-architecture.png)

*Figure 3: Wazuh SIEM collection, normalization, correlation engine, detection use cases (`UC-01`–`UC-06`), and NIST SP 800-61 incident response lifecycle.*

Telemetry flows from WAF/CDN, API Gateway, AuthN/AuthZ, REST API, PostgreSQL/Redis, and Cloud/VPC logs via **Wazuh Agents** and **Fluent Bit / OpenTelemetry** over **one-way mTLS** into the Wazuh Manager and OpenSearch-backed Indexer (**Hot 30d → Warm 90d → Cold WORM 365d**). Operational SLAs target **<5 sec ingestion lag**, **≤15 min Critical triage**, **≤1 hr High triage**, and **≤4 hr Medium triage**.

*(Full SOC design: [`SOC-SIEM/soc-siem-architecture.md`](../SOC-SIEM/soc-siem-architecture.md))*

---

## 14. Security Events and Detection Use Cases

Twelve normalized JSON events (**`EVT-01`–`EVT-12`**) cover all 10 required telemetry types plus bulk exports and cloud IAM modifications: successful logins (`EVT-01`), failed logins (`EVT-02`), repeated login failures (`EVT-03`), password resets (`EVT-04`), registrations (`EVT-05`), privilege escalations (`EVT-06`), unauthorized API calls (`EVT-07`), database errors (`EVT-08`), suspicious uploads (`EVT-09`), unusual outbound traffic (`EVT-10`), bulk data exports (`EVT-11`), and IAM/KMS changes (`EVT-12`).

| Use Case ID | Detection Use Case | MITRE ATT&CK | Severity | Trigger Summary |
| --- | --- | --- | :---: | --- |
| `UC-01` | Brute-Force Login Detection | `T1110` | High (10) | ≥5 `EVT-02` failures per IP/user in 120s |
| `UC-02` | Privilege Escalation Detection | `T1098` / `T1078.004` | Critical (13) | Unapproved/self role elevation (`EVT-06`) or IAM `*` (`EVT-12`) |
| `UC-03` | Account Takeover Detection | `T1078` | High (11) | Brute force → `EVT-01` success or new IP + `EVT-04` reset |
| `UC-04` | API Abuse / BOLA Enumeration | `T1190` | Med–High (9) | ≥15 `401`/`403` across ≥5 IDs in 5m or SQL error bursts |
| `UC-05` | Possible Data Exfiltration | `T1567` / `T1041` | Critical (13) | Export >500 MB / 5× baseline or large non-allowlisted egress |
| `UC-06` | Suspicious File Upload *(Bonus)* | `T1105` | High (10) | AV hit, MIME mismatch, or double extension (`EVT-09`) |

*(Wazuh XML rules, pseudocode & synthetic sample alerts: [`SOC-SIEM/security-events.md`](../SOC-SIEM/security-events.md), [`detection-use-cases.md`](../SOC-SIEM/detection-use-cases.md), [`sample-alerts.md`](../SOC-SIEM/sample-alerts.md))*

---

## 15. Zero Trust Security Design

Aligned with **NIST SP 800-207** and **CISA Zero Trust Maturity Model v2.0**, SecureCloud eliminates implicit network trust in favor of continuous, per-request verification mediated by **Policy Enforcement Points (IAP, API Gateway, Service Mesh)** and a central **Policy Engine / Policy Administrator** fed by live identity, MDM, GeoIP, and Wazuh SIEM signals.

![SecureCloud Zero Trust Security Architecture](../Architecture/zero-trust-architecture.png)

*Figure 4: Zero Trust control plane, Policy Enforcement Points (`PEP-1`–`PEP-3`), live risk telemetry inputs, and micro-segmented resource protection across all seven pillars.*

Zero Trust protections span **Users** (FIDO2 MFA, JIT PAM), **Devices** (MDM + EDR posture), **Applications** (IAP per app, CSP/SRI), **APIs** (per-request PDP + BOLA checks), **Networks** (default-deny L7 micro-segmentation), **Cloud Workloads** (SPIFFE mTLS, IMDSv2, no static keys), and **Databases** (no public IP, TLS 1.3, PostgreSQL RLS, AES-256).

*(Full Conditional Access matrix & micro-segmentation policy: [`Zero-Trust/zero-trust-security-design.md`](../Zero-Trust/zero-trust-security-design.md))*

---

## 16. Security Remediation Roadmap

| Phase | Timeline | Focus Area | Key Actions | Primary Owner |
| --- | --- | --- | --- | --- |
| **Phase 1** | Weeks 1–4 | **Critical Security Fixes** | Secret removal + `gitleaks`, BOLA + Postgres RLS, parameterized SQL, SSE-KMS + TLS 1.3 | DevSecOps, Backend, DBA, Cloud |
| **Phase 2** | Weeks 5–8 | **AuthN & Access Control** | Mandatory MFA, Argon2id, asymmetric JWT + `HttpOnly` cookie, RBAC PDP + JIT PAM | IAM, Backend, Frontend |
| **Phase 3** | Weeks 9–14 | **API & App Security** | OpenAPI schema + DTOs, Redis rate limits, headers/CSP, IMDSv2/SSRF, AV upload pipeline, SCA | API, Edge, SecEng, DevSecOps |
| **Phase 4** | Weeks 15–20 | **SOC / SIEM Implementation** | Isolated Wazuh `TB-06`, `EVT-01`–`12` shipping, `UC-01`–`06` rules, IR playbooks | SecOps, SOC, IR Team |
| **Phase 5** | Weeks 21–32 | **Zero Trust Implementation** | IAP + MDM posture, Envoy mTLS mesh, HMAC webhooks, live SIEM risk revocation | IAM, Platform, SecOps |
| **Phase 6** | Weeks 33–52+ | **Continuous Monitoring** | Quarterly access reviews, semi-annual pentests, MTTD/MTTR KPIs, annual DR/IR drills | CISO, SecOps, AppSec |

*(Action-level table & maturity progression: [`Remediation/security-remediation-roadmap.md`](../Remediation/security-remediation-roadmap.md))*

---

## 17. Conclusion

This assessment delivers a cohesive, defense-in-depth security blueprint for the **SecureCloud SaaS Platform**, integrating **application architecture**, **STRIDE threat modelling**, **OWASP web/API evaluation**, **modern cryptography and PKI**, **least-privilege IAM/RBAC/MFA**, **Wazuh SOC/SIEM detection engineering**, **NIST SP 800-207 Zero Trust**, and a **6-phase remediation roadmap**.

No single control—neither a WAF, nor strong encryption, nor MFA alone—can protect a multi-tenant SaaS platform against determined adversaries. By layering **preventive controls** (PDP + Postgres RLS, Argon2id + WebAuthn, mTLS, KMS), **detective controls** (immutable Wazuh SIEM correlation `UC-01`–`UC-06`), and **responsive controls** (automated JTI revocation, NIST SP 800-61 playbooks), SecureCloud systematically drives down both breach likelihood and blast radius.

To complete the practical verification stage of this academic assignment, the assessor should launch the local **OWASP Juice Shop** container bound to `127.0.0.1:3000`, execute test cases `TC-01`–`TC-08` with OWASP ZAP, Postman, and Wireshark, store authentic captures inside `Web-API-Security/evidence/`, and update the pending result fields accordingly.

---

## 18. References

1. OWASP Top 10:2021 — https://owasp.org/Top10/
2. OWASP API Security Top 10:2023 — https://owasp.org/API-Security/editions/2023/en/0x00-header/
3. OWASP ASVS v4.0.3 — https://owasp.org/www-project-application-security-verification-standard/
4. OWASP Testing Guide (WSTG) v4.2 — https://owasp.org/www-project-web-security-testing-guide/
5. OWASP Cheat Sheet Series — https://cheatsheetseries.owasp.org/
6. Shostack, A. (2014). *Threat Modeling: Designing for Security.* Wiley. (STRIDE Framework)
7. NIST SP 800-30 Rev. 1 — *Guide for Conducting Risk Assessments.*
8. NIST SP 800-57 Part 1 Rev. 5 — *Recommendation for Key Management.*
9. NIST SP 800-61 Rev. 2 — *Computer Security Incident Handling Guide.*
10. NIST SP 800-63B — *Digital Identity Guidelines.*
11. NIST SP 800-207 — *Zero Trust Architecture.*
12. CISA Zero Trust Maturity Model v2.0 — https://www.cisa.gov/zero-trust-maturity-model
13. IETF RFC 8446 (TLS 1.3), RFC 9106 (Argon2), RFC 7636 (PKCE), RFC 7519 (JWT), RFC 9457 (Problem Details).
14. MITRE ATT&CK Enterprise Matrix — https://attack.mitre.org/
15. Wazuh Official Documentation — https://documentation.wazuh.com/
16. OWASP Juice Shop, OWASP ZAP, Postman, and Wireshark Official Documentation.

*(Complete annotated bibliography: [`References/references.md`](../References/references.md))*
