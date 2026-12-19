# Security Remediation Roadmap — SecureCloud SaaS Platform

> **Document ID:** `SC-REM-001` | **Version:** `1.0` | **Horizon:** 6 Phases (12 Months / 52 Weeks)  
> **Related:** [risk-register.md](../Threat-Model/risk-register.md) | [security-findings.md](../Web-API-Security/security-findings.md) | [zero-trust-security-design.md](../Zero-Trust/zero-trust-security-design.md)

---

## 1. Roadmap Overview (6-Phase Timeline)

```mermaid
flowchart LR
    P1["Phase 1<br/>Critical Fixes<br/>(Weeks 1–4)"] --> P2["Phase 2<br/>AuthN & Access<br/>(Weeks 5–8)"]
    P2 --> P3["Phase 3<br/>API & App Sec<br/>(Weeks 9–14)"]
    P3 --> P4["Phase 4<br/>SOC / SIEM<br/>(Weeks 15–20)"]
    P4 --> P5["Phase 5<br/>Zero Trust<br/>(Weeks 21–32)"]
    P5 --> P6["Phase 6<br/>Continuous Ops<br/>(Weeks 33–52+)"]
```

---

## 2. Detailed Phased Remediation Plan

### Phase 1: Critical Security Fixes (Weeks 1–4 | Immediate)
*Goal: Eliminate catastrophic exposure pathways (`RSK-01`, `RSK-03`, `RSK-04`, `RSK-06`, `RSK-09`).*

| ID | Action Item | Priority | Timeline | Responsible Team | Expected Outcome | Linked Risks |
| --- | --- | :---: | --- | --- | --- | --- |
| `REM-101` | Remove any hardcoded secrets; deploy pre-commit & CI secret scanning (`gitleaks`), migrate to Secrets Manager / KMS | **P1 — Critical** | Weeks 1–2 | DevSecOps / Platform Eng | Zero secrets in Git history or container images; automated rotation enabled | `RSK-06` |
| `REM-102` | Enforce server-side ownership checks (BOLA) and PostgreSQL Row-Level Security (RLS) on tenant tables | **P1 — Critical** | Weeks 1–3 | Backend Eng / DBA | Cross-tenant reads/writes impossible even under forged object IDs | `RSK-01` |
| `REM-103` | Audit & remediate dynamic SQL; mandate parameterized queries & least-privilege DB runtime user | **P1 — Critical** | Weeks 1–3 | Backend Eng | Eliminates SQL injection attack surface across API endpoints | `RSK-03` |
| `REM-104` | Block public Object Storage ACLs, enable AES-256 SSE-KMS at rest, enforce TLS 1.2+/1.3 + HSTS | **P1 — Critical** | Weeks 2–4 | Cloud Infra Eng | Zero unencrypted data exposure or public storage bucket leaks | `RSK-09` |

---

### Phase 2: Authentication & Access-Control Improvements (Weeks 5–8 | Urgent)
*Goal: Harden identity lifecycle, credential security, RBAC/BFLA, and token integrity (`RSK-02`, `RSK-04`, `RSK-05`).*

| ID | Action Item | Priority | Timeline | Responsible Team | Expected Outcome | Linked Risks |
| --- | --- | :---: | --- | --- | --- | --- |
| `REM-201` | Enforce mandatory MFA (FIDO2/WebAuthn for `ROL-01`/`ROL-02`, TOTP/WebAuthn for all users) | **P1 — Critical** | Weeks 5–6 | IAM / Auth Team | Eliminates single-factor credential-stuffing takeover | `RSK-04` |
| `REM-202` | Migrate password storage to Argon2id (`m=65536, t=3, p=4`), breached-password check, progressive lockout | **P1 — High** | Weeks 5–7 | IAM / Backend Eng | Strong offline cracking resistance and automated brute-force defense | `RSK-04` |
| `REM-203` | Implement asymmetric JWT (`ES256`/`RS256` via KMS), 15m TTL, `HttpOnly; Secure; SameSite=Strict` refresh cookie, Redis JTI revocation | **P1 — High** | Weeks 6–8 | IAM / Frontend Eng | Defeats token forgery, `localStorage` XSS theft, and post-logout replay | `RSK-05` |
| `REM-204` | Deploy centralized deny-by-default RBAC/ABAC PDP across all routes/methods + JIT PAM for `ROL-01` | **P1 — High** | Weeks 6–8 | Backend / IAM Team | Blocks BFLA, mass assignment, and standing admin privilege abuse | `RSK-02` |

---

### Phase 3: API & Application Security Hardening (Weeks 9–14 | High)
*Goal: Harden web/API attack surface, uploads, SSRF, headers, and dependency supply chain (`RSK-07`, `RSK-08`, `RSK-10`, `RSK-11`, `RSK-13`).*

| ID | Action Item | Priority | Timeline | Responsible Team | Expected Outcome | Linked Risks |
| --- | --- | :---: | --- | --- | --- | --- |
| `REM-301` | Enforce OpenAPI 3.1 request/response schema validation, explicit DTO allowlists, RFC 7807 generic errors | **P2 — High** | Weeks 9–11 | API Platform / Backend | Blocks mass assignment, excessive data exposure, and stack-trace leaks | `RSK-02`, `RSK-08` |
| `REM-302` | Implement Redis token-bucket rate limiting (`5/min` auth, `120/min` API, `10/hr` export) + WAF bot protection | **P2 — High** | Weeks 9–11 | Cloud Infra / Edge Team | Prevents brute force, scraping, and resource exhaustion | `RSK-10` |
| `REM-303` | Deploy strict HTTP security headers (`CSP`, `HSTS`, `nosniff`, `DENY`), DOMPurify, SRI, and strict CORS allowlist | **P2 — High** | Weeks 10–12 | Frontend / Edge Team | Strong browser-side XSS, clickjacking, and MIME-sniffing protection | `RSK-08` |
| `REM-304` | Enforce IMDSv2, deny-by-default egress firewall blocking RFC1918/link-local, and URL allowlists | **P2 — High** | Weeks 11–13 | Cloud Infra Eng | Prevents SSRF to internal VPC hosts or cloud metadata credentials | `RSK-07` |
| `REM-305` | Build quarantine + magic-byte + async AV scan upload pipeline with UUID renaming and `Content-Disposition: attachment` | **P2 — High** | Weeks 11–14 | Backend / SecEng | Neutralizes malware hosting and XSS via file uploads | `RSK-11` |
| `REM-306` | Integrate automated SAST, SCA/SBOM (Trivy/Dependabot), and container signing (Cosign) into CI/CD | **P3 — Medium** | Weeks 12–14 | DevSecOps | Continuous detection of outdated/vulnerable packages & image tampering | `RSK-13` |

---

### Phase 4: SOC / SIEM Implementation (Weeks 15–20 | High)
*Goal: Establish immutable visibility, correlation detections, and incident-response readiness (`RSK-12`).*

| ID | Action Item | Priority | Timeline | Responsible Team | Expected Outcome | Linked Risks |
| --- | --- | :---: | --- | --- | --- | --- |
| `REM-401` | Provision isolated SecOps cloud account (`TB-06`), deploy Wazuh Manager, Indexer (WORM 365d), and MFA-protected Dashboard | **P2 — High** | Weeks 15–17 | SecOps / Cloud Eng | Tamper-resistant centralized telemetry platform separated from prod | `RSK-12` |
| `REM-402` | Instrument Fluent Bit / OTel & Wazuh Agents across all tiers for structured JSON logging (`EVT-01`–`EVT-12`) with PII masking | **P2 — High** | Weeks 16–18 | Platform / SecOps | 100% security event visibility with zero secret/PII leakage in logs | `RSK-12` |
| `REM-403` | Deploy & validate Wazuh custom detection rules (`UC-01`–`UC-06`), tune thresholds, and run tabletop simulations | **P2 — High** | Weeks 18–20 | SOC Analysts / IR Team | Verified real-time alerting for brute force, escalation, ATO, BOLA, exfil | `RSK-12` |
| `REM-404` | Establish NIST SP 800-61 IR playbooks, ticketing integration, and SLA escalation paths (Crit ≤15m) | **P3 — Medium** | Weeks 19–20 | SOC Lead / IR Team | Repeatable containment and forensic evidence preservation | `RSK-12` |

---

### Phase 5: Zero Trust Implementation (Weeks 21–32 | Strategic)
*Goal: Transition from perimeter assumptions to continuous NIST SP 800-207 verification (`RSK-14`).*

| ID | Action Item | Priority | Timeline | Responsible Team | Expected Outcome | Linked Risks |
| --- | --- | :---: | --- | --- | --- | --- |
| `REM-501` | Deploy Identity-Aware Proxy (IAP) for admin, SIEM, and staging consoles gated by MDM device posture + FIDO2 MFA | **P2 — High** | Weeks 21–24 | IAM / Workplace IT | Unmanaged devices blocked from privileged interfaces | `RSK-04`, `RSK-14` |
| `REM-502` | Roll out service mesh (Envoy/mTLS) with SPIFFE workload identities (24h certs) and default-deny Kubernetes `NetworkPolicy` | **P3 — Medium** | Weeks 23–28 | Platform / Cloud Eng | Full east-west encryption and micro-segmentation across microservices | `RSK-14` |
| `REM-503` | Enforce HMAC-SHA256 webhook verification with replay windows + idempotency keys | **P3 — Medium** | Weeks 25–26 | Backend / Billing Eng | Eliminates spoofed billing webhook manipulation | `RSK-14` |
| `REM-504` | Integrate Wazuh risk scores with Policy Engine (PE) for dynamic conditional access & automated token revocation | **P3 — Medium** | Weeks 28–32 | IAM / SecOps Team | Live continuous authentication terminating compromised sessions automatically | `RSK-04`, `RSK-12` |

---

### Phase 6: Continuous Monitoring & Improvement (Weeks 33–52+ | Ongoing)
*Goal: Sustain posture, measure effectiveness, and validate residual risk reduction.*

| ID | Action Item | Priority | Timeline | Responsible Team | Expected Outcome |
| --- | --- | :---: | --- | --- | --- |
| `REM-601` | Execute quarterly IAM/RBAC access reviews and dormant account pruning | **Ongoing** | Quarterly | Security Admin (`ROL-02`) | Prevents privilege creep across all 6 roles |
| `REM-602` | Conduct semi-annual authorized penetration tests (external/internal/API) & DAST regression scans | **Ongoing** | Every 6 months | AppSec / Third-Party Assessor | Independent validation of residual risks |
| `REM-603` | Track SOC KPIs: MTTD, MTTR, false-positive rate, patch SLA compliance, phishing click rate | **Ongoing** | Monthly | SOC Lead / CISO | Quantifiable maturity improvement over time |
| `REM-604` | Run annual disaster recovery, KMS key-rotation, and ransomware tabletop exercises | **Ongoing** | Annual | IR / SRE / Leadership | Proven operational resilience and compliance readiness |

---

## 3. Expected Security Maturity Progression

| Maturity Metric | Baseline (Pre-Remediation) | After Phase 2 (Wk 8) | After Phase 4 (Wk 20) | After Phase 5 (Wk 32) |
| --- | :---: | :---: | :---: | :---: |
| **Critical Risks Open (`RSK-01`, `04`, `06`)** | 3 | 0 | 0 | 0 |
| **MFA Adoption (Admin / All Users)** | Optional / Low | 100% / 100% | 100% / 100% | 100% Phishing-Resistant (Admin) |
| **Centralized SIEM Event Coverage** | Partial / Local | Partial | 100% (`EVT-01`–`12`) | 100% + Dynamic Risk Feedback |
| **Network Micro-Segmentation** | Subnet-level | Subnet-level | Subnet + Egress Lock | Full mTLS Mesh + L7 Default-Deny |
