# Task 3 — Advanced Web, Identity & Security Operations Assessment

[![Assessment Type](https://img.shields.io/badge/Assessment-Web%20%7C%20API%20%7C%20IAM%20%7C%20SOC%20%7C%20Zero%20Trust-1e3a8a)](Report/Task-3-Final-Report.md)
[![OWASP](https://img.shields.io/badge/Framework-OWASP%20Top%2010%20%7C%20API%20Top%2010-0f766e)](Web-API-Security/owasp-top-10-analysis.md)
[![Zero Trust](https://img.shields.io/badge/Architecture-NIST%20SP%20800--207-7c3aed)](Zero-Trust/zero-trust-security-design.md)
[![SIEM](https://img.shields.io/badge/SIEM-Wazuh-b45309)](SOC-SIEM/soc-siem-architecture.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155)](LICENSE)

> **Target Reference Platform:** **SecureCloud SaaS Platform** *(fictional enterprise multi-tenant B2B SaaS)*  
> **Controlled Practical Lab:** **OWASP Juice Shop** & **OWASP Mutillidae II** *(local lab — `localhost`)* + **Wireshark**  
> **Status:** Complete documentation, diagrams, threat model, detection engineering, remediation roadmap & final academic report. **18 lab evidence screenshots** are attached in [`images/`](images/) (OWASP Juice Shop, SQLi, XSS/CSRF on Mutillidae II, and Wireshark HTTP vs. TLS captures); remaining API/ZAP/Postman tests are marked **Pending Manual Execution**.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Objectives](#objectives)
- [Technologies & Security Tools](#technologies--security-tools)
- [Architecture Overview](#architecture-overview)
- [Project Folder Structure](#project-folder-structure)
- [Security Assessment Methodology](#security-assessment-methodology)
- [OWASP Top 10 & API Security Coverage](#owasp-top-10--api-security-coverage)
- [Cryptography & PKI Design](#cryptography--pki-design)
- [IAM, RBAC & MFA Design](#iam-rbac--mfa-design)
- [SOC / SIEM Design (Wazuh)](#soc--siem-design-wazuh)
- [Zero Trust Security Design](#zero-trust-security-design)
- [Screenshots & Lab Evidence](#screenshots--lab-evidence)
- [Local Lab Installation & Safe Testing Instructions](#local-lab-installation--safe-testing-instructions)
- [Final Academic Report](#final-academic-report)
- [References](#references)
- [Ethical & Legal Disclaimer](#ethical--legal-disclaimer)

---

## Project Overview

This repository presents an end-to-end **Advanced Web, Identity, and Security Operations Assessment** modeled on a fictional multi-tenant B2B SaaS platform named **SecureCloud SaaS Platform**. It combines **offensive assessment methodology** (OWASP web/API testing plans, STRIDE threat modelling, risk register) with **defensive enterprise architecture** (Cryptography/PKI, IAM/RBAC/MFA, Wazuh SOC/SIEM detection engineering, NIST SP 800-207 Zero Trust design, and a 6-phase remediation roadmap).

---

## Objectives

1. Design a realistic multi-tier SaaS architecture with clear **trust boundaries (`TB-01`–`TB-06`)** and **data flows (`DF-01`–`DF-14`)**.
2. Execute a **STRIDE threat model** and build a prioritized **14-risk register (`RSK-01`–`RSK-14`)**.
3. Assess web and REST API security against **OWASP Top 10 (2021)** and **OWASP API Security Top 10 (2023)** principles.
4. Prepare **8 authorized, reproducible local lab tests (`TC-01`–`TC-08`)** using OWASP Juice Shop, OWASP ZAP, Postman, and Wireshark.
5. Architect strong **Cryptography & PKI**, **IAM/RBAC/MFA (6 roles)**, **Wazuh SOC/SIEM (12 events, 6 detection use cases)**, and **Zero Trust** defenses.
6. Deliver a phased **6-phase remediation roadmap** and a publication-ready **final academic report**.

---

## Technologies & Security Tools

| Category | Tools / Standards |
| --- | --- |
| **Web & API Assessment** | OWASP Juice Shop (local), OWASP ZAP, Postman, Browser DevTools, Wireshark |
| **Frameworks & Standards** | OWASP Top 10 (2021), OWASP API Top 10 (2023), ASVS v4.0.3, Microsoft STRIDE, NIST SP 800-30 / 800-57 / 800-61 / 800-63B / 800-207, MITRE ATT&CK |
| **Identity & Cryptography** | OAuth 2.0 / OIDC + PKCE, FIDO2/WebAuthn, TOTP, Argon2id, TLS 1.3, mTLS, AES-256-GCM, KMS/HSM |
| **SIEM & SecOps** | Wazuh Manager / Indexer / Dashboard, Fluent Bit / OpenTelemetry, WORM Retention |
| **Architecture & Diagrams** | High-resolution exported PNG diagrams + embedded Mermaid diagrams |

---

## Architecture Overview

![SecureCloud SaaS Platform Application Architecture](Architecture/application-architecture.png)

*Figure 1: Logical architecture spanning External Internet, Edge/DMZ (`TB-01`), Identity Tier (`TB-02`), App Compute (`TB-03`), Isolated Data Tier (`TB-04`), Cloud Services (`TB-05`), and isolated Wazuh SOC/SIEM (`TB-06`).*

Explore all architecture artifacts:
- [Application Architecture (`application-architecture.md`)](Architecture/application-architecture.md)
- [Level-1 Data Flow Diagram (`data-flow-diagram.md`)](Architecture/data-flow-diagram.md) · [PNG Diagram](Architecture/data-flow-diagram.png)
- [Trust Boundaries (`trust-boundaries.md`)](Architecture/trust-boundaries.md)

---

## Project Folder Structure

```text
Task-3-Advanced-Web-Identity-Security/
├── README.md
├── LICENSE
├── Architecture/
│   ├── application-architecture.md
│   ├── data-flow-diagram.md
│   ├── trust-boundaries.md
│   ├── application-architecture.png
│   ├── data-flow-diagram.png
│   ├── soc-siem-architecture.png
│   └── zero-trust-architecture.png
├── Threat-Model/
│   ├── threat-model.md
│   └── risk-register.md
├── Web-API-Security/
│   ├── web-security-assessment.md
│   ├── api-security-assessment.md
│   ├── owasp-top-10-analysis.md
│   ├── security-findings.md
│   └── evidence/
│       └── README.md
├── Cryptography-PKI/
│   └── cryptography-pki-design.md
├── IAM-RBAC-MFA/
│   └── identity-access-management.md
├── SOC-SIEM/
│   ├── soc-siem-architecture.md
│   ├── security-events.md
│   ├── detection-use-cases.md
│   └── sample-alerts.md
├── Zero-Trust/
│   └── zero-trust-security-design.md
├── Remediation/
│   └── security-remediation-roadmap.md
├── Report/
│   └── Task-3-Final-Report.md
├── References/
│   └── references.md
└── images/
    ├── Screenshot 2026-12-19 224343.png
    ├── SQL 1.jpg … sql 7.jpg
    ├── xss 1.jpg … xss 7.jpg, xss8.jpg
    └── Wireshark 1.jpg, wireshark 2.jpg
```

---

## Security Assessment Methodology

1. **Architecture Decomposition** → Map components, assets (`AST-01`–`AST-12`), flows (`DF-01`–`DF-14`), and boundaries (`TB-01`–`TB-06`).
2. **STRIDE Threat Modelling** → Identify 18 threats (`THR-01`–`THR-18`) and score 14 risks (`RSK-01`–`RSK-14`) on a 5×5 matrix.
3. **Web & API Control Review** → Evaluate against OWASP Top 10 (2021), OWASP API Top 10 (2023), and ASVS principles; catalog 12 verification-pending findings (`FND-01`–`FND-12`).
4. **Authorized Local Lab Testing Plan** → Execute 8 non-destructive scenarios (`TC-01`–`TC-08`) strictly against local OWASP Juice Shop.
5. **Defensive Architecture Engineering** → Design PKI/Cryptography, IAM/RBAC/MFA, Wazuh SOC/SIEM, and Zero Trust controls.
6. **Prioritized Remediation Roadmap** → Sequence fixes across 6 actionable phases (`Phase 1`–`Phase 6`).

---

## OWASP Top 10 & API Security Coverage

| Document | Scope |
| --- | --- |
| [OWASP Top 10 Analysis](Web-API-Security/owasp-top-10-analysis.md) | Full `A01:2021` through `A10:2021` mapping to SecureCloud controls & tests |
| [Web Security Assessment](Web-API-Security/web-security-assessment.md) | Input validation, output encoding, sessions, passwords, CSRF, headers, cookies, errors + `TC-01`–`TC-04`, `TC-06`–`TC-08` |
| [API Security Assessment](Web-API-Security/api-security-assessment.md) | REST endpoints, `API1:2023`–`API10:2023`, BOLA/BFLA, rate limiting, JWT + `TC-05` |
| [Security Findings Register](Web-API-Security/security-findings.md) | 12 findings (`FND-01`–`FND-12`) clearly labeled **Verification Pending** |

---

## Cryptography & PKI Design

Highlights from [cryptography-pki-design.md](Cryptography-PKI/cryptography-pki-design.md):
- **In Transit:** TLS 1.3 (TLS 1.2 fallback) externally with HSTS preload; **mTLS** with 24-hour SPIFFE workload certs internally.
- **At Rest:** **AES-256-GCM** envelope encryption via Cloud KMS / HSM (SSE-KMS with per-tenant context).
- **Passwords:** **Argon2id** (`m=65536 KiB`, `t=3`, `p=4`) + 16-byte CSPRNG salt + breached-password screening.
- **PKI & Keys:** Offline Root CA + automated internal issuing CA; asymmetric `ES256`/`RS256` JWT signing keys rotated every 90 days; **zero hardcoded secrets**.

---

## IAM, RBAC & MFA Design

Highlights from [identity-access-management.md](IAM-RBAC-MFA/identity-access-management.md):
- **6 Defined Roles:** Super Administrator (`ROL-01`), Security Administrator (`ROL-02`), Application Administrator (`ROL-03`), Developer (`ROL-04`), Standard User (`ROL-05`), Read-Only Auditor (`ROL-06`).
- **Controls:** Full Role-Permission Matrix, Separation of Duties, **FIDO2/WebAuthn** phishing-resistant MFA for privileged roles, OAuth 2.0/OIDC **PKCE** flow, NIST SP 800-63B passwords, JIT PAM, Joiner–Mover–Leaver lifecycle, and quarterly access reviews.

---

## SOC / SIEM Design (Wazuh)

![SecureCloud SOC / SIEM Architecture](Architecture/soc-siem-architecture.png)

- [SOC/SIEM Architecture](SOC-SIEM/soc-siem-architecture.md) — Isolated `TB-06` Wazuh Manager, Indexer (365d WORM), Dashboard, and NIST SP 800-61 response SLAs.
- [Security Events Catalog](SOC-SIEM/security-events.md) — **12 structured JSON events (`EVT-01`–`EVT-12`)** covering logins, failures, lockouts, resets, registrations, privilege escalation, unauthorized API calls, DB errors, suspicious uploads, outbound traffic, bulk exports, and IAM changes.
- [Detection Use Cases](SOC-SIEM/detection-use-cases.md) — **6 detection use cases (`UC-01`–`UC-06`)** with MITRE ATT&CK mapping, Wazuh XML rule examples, pseudocode, investigation steps, and response actions.
- [Sample Alerts](SOC-SIEM/sample-alerts.md) — Synthetic/illustrative JSON alert payloads (`ALT-01`–`ALT-06`).

---

## Zero Trust Security Design

![SecureCloud Zero Trust Security Architecture](Architecture/zero-trust-architecture.png)

Explore [zero-trust-security-design.md](Zero-Trust/zero-trust-security-design.md) for the complete **NIST SP 800-207** control plane (Policy Engine, Policy Administrator, IAP/Gateway/Service Mesh PEPs), Conditional Access matrix, and application across **Users, Devices, Applications, APIs, Networks, Cloud Workloads, and Databases**.

---

## Screenshots & Lab Evidence

Authentic lab screenshots captured during local authorized testing are stored in [`images/`](images/) (covering **OWASP Juice Shop**, **OWASP Mutillidae II** on `localhost`, and **Wireshark** protocol captures). Test cases not yet captured remain clearly marked as **Pending Manual Execution**.

### 1. Target Lab Environment — OWASP Juice Shop

![OWASP Juice Shop Local Lab Storefront](images/Screenshot%202026-12-19%20224343.png)

*Evidence 1 (`Screenshot 2026-12-19 224343.png`): Local OWASP Juice Shop web storefront (`All Products` catalog view and cookie consent banner) prepared for controlled web/API security testing.*

---

### 2. SQL Injection Testing — OWASP Mutillidae II (`http://localhost/mutillidae/`)

| Step | Evidence Screenshot | Observation |
| --- | --- | --- |
| **Setup** | ![Mutillidae II Home Page](images/SQL%201.jpg) | OWASP Mutillidae II v2.12.5 running locally at `Security Level: 0 (Hosed)` on `http://localhost/mutillidae/` (Kali Linux lab). |
| **Input Surface** | ![Mutillidae II Blog Entry Page](images/sql%202.jpg) | Authenticated `Add New Blog Entry` page (`add-to-your-blog.php`, user `cyber`) inspected for input handling. |
| **Module Selection** | ![SQLi Menu Selection](images/sql%203.jpg) | Navigating to `OWASP 2017 → A1 - Injection (SQL) → SQLi - Extract Data → User Info (SQL)` (user `sai`). |
| **Injection Probe** | ![SQLi Payload Input](images/sql%204.jpg) | Submitting SQL comment payload `admin' #` into the `User Lookup (SQL)` username field. |
| **Data Exposure** | ![SQLi Extracted Admin Record](images/sql%205.jpg) | Query returned the `System Administrator` (`admin`) record including plaintext password and client secret — demonstrating SQLi + plaintext storage impact. |
| **Column Enumeration** | ![SQLi ORDER BY Probe](images/sql%206.jpg) | Testing column count via `admin' ORDER BY 11#` inside `User Lookup (SQL)`. |
| **Verbose Error Leak** | ![SQLi Verbose Stack Trace](images/sql%207.jpg) | Raw MySQL/PHP exception (`Unknown column '11' in 'ORDER BY'`) leaking the SQL query, server file path (`MySQLHandler.php`), line number, and stack trace. |

> **Defensive Takeaway:** Mitigate with parameterized queries / prepared statements, allowlisted `ORDER BY` identifiers, Argon2id password hashing, KMS secret storage, and generic RFC 7807 error responses (`RSK-03`, `RSK-06`, `RSK-08`).

---

### 3. Cross-Site Scripting (XSS) & CSRF Observations — OWASP Mutillidae II

| Step | Evidence Screenshot | Observation |
| --- | --- | --- |
| **Module Menu** | ![XSS Module Menu](images/xss%201.jpg) | Navigating to `OWASP 2017 → A7 - Cross Site Scripting (XSS)` (Reflected, Persistent, DOM-Based, CSRF). |
| **Echo Selection** | ![Reflected XSS Echo Selection](images/xss%202.jpg) | Selecting `Reflected (First Order) → Echo Message` (`echo.php`). |
| **Baseline Input** | ![Benign Input Form](images/xss%203.jpg) | Entering benign baseline string `usha` into the `Echo Message` input field. |
| **Baseline Output** | ![Benign Reflected Output](images/xss%204.jpg) | Page reflects `Results for usha` directly into the HTML response body. |
| **Reflected XSS Verified** | ![Reflected XSS Alert Executed](images/xss%205.jpg) | Submitting `<script>alert('XSS')</script>` executes a JavaScript `alert` dialog (`XSS`) on `localhost`. |
| **Persistent XSS & CSRF Check** | ![Stored XSS Input and CSRF Info](images/xss%206.png) | Testing `<script>alert("Stored XSS")</script>` on `Add New Blog Entry`; also highlights `CSRF Protection Information: Validation not performed`. |
| **POST Resubmission** | ![Browser Form Resubmission Prompt](images/xss%207.jpg) | Refreshing the POST page triggers a browser `Resend / Cancel` prompt (missing Post/Redirect/Get pattern). |
| **Duplicate Entry & No CSRF Token** | ![Duplicate Blog Entry Table](images/xss8.jpg) | Blog table records `2 Current Blog Entries` after resubmission while CSRF token validation remains disabled. |

> **Defensive Takeaway:** Mitigate with context-aware output encoding, DOMPurify sanitization, strict `Content-Security-Policy` (no `'unsafe-inline'`), synchronizer/double-submit CSRF tokens, `SameSite=Strict` cookies, and Post/Redirect/Get (`RSK-08`).

---

### 4. Network Traffic Analysis — Wireshark (`HTTP` vs. `TLS 1.2 / 1.3`)

| Capture | Evidence Screenshot | Observation |
| --- | --- | --- |
| **Plaintext HTTP (`Port 80`)** | ![Wireshark HTTP Capture](images/Wireshark%201.jpg) | Live Wi-Fi capture showing unencrypted `HTTP` traffic (`Port 80`, `Continuation` frames and TCP ACKs), demonstrating why plaintext transport exposes payloads on the wire. |
| **Encrypted TLS (`Port 443`)** | ![Wireshark TLS Capture](images/wireshark%202.jpg) | Capture showing `TLSv1.2` and `TLSv1.3` handshakes (`Server Hello`, `Change Cipher Spec`, `Application Data` over `Port 443`) encrypting payload content in transit. |

> **Defensive Takeaway:** Enforce TLS 1.3 (TLS 1.2 ECDHE fallback) with HSTS preload externally and mTLS internally across all trust boundaries (`RSK-09`).

---

### 5. Evidence Status Summary (Completed vs. Pending)

| Evidence Area | Test Case | Status | Location / Expected File |
| --- | --- | --- | --- |
| **OWASP Juice Shop Lab Setup** | Lab Prep | **Captured** | `images/Screenshot 2026-12-19 224343.png` |
| **SQL Injection Testing (Mutillidae II)** | `TC-03` | **Captured (7 screenshots)** | `images/SQL 1.jpg` – `images/sql 7.jpg` |
| **XSS & CSRF Testing (Mutillidae II)** | `TC-04` | **Captured (8 screenshots)** | `images/xss 1.jpg` – `images/xss 7.jpg`, `images/xss8.jpg` |
| **Wireshark HTTP vs. TLS Analysis** | `TC-06` (Network) | **Captured (2 screenshots)** | `images/Wireshark 1.jpg`, `images/wireshark 2.jpg` |
| **Auth Security (MFA / Lockout / JWT)** | `TC-01` | Pending Manual Execution | `Web-API-Security/evidence/TC-01-auth-security.png` |
| **Broken Access Control (Horizontal/Vertical)** | `TC-02` | Pending Manual Execution | `Web-API-Security/evidence/TC-02-broken-access-control.png` |
| **API Authorization (Postman BOLA/BFLA)** | `TC-05` | Pending Manual Execution | `Web-API-Security/evidence/TC-05-api-authorization.png` |
| **Session Cookies & Storage (DevTools)** | `TC-06` (Browser) | Pending Manual Execution | `Web-API-Security/evidence/TC-06-session-security.png` |
| **Security Headers & ZAP Baseline Report** | `TC-07` | Pending Manual Execution | `Web-API-Security/evidence/TC-07-security-headers.png`, `ZAP-01-juiceshop-baseline.html` |
| **Rate Limiting (Postman Runner)** | `TC-08` | Pending Manual Execution | `Web-API-Security/evidence/TC-08-rate-limiting.png` |

---

## Local Lab Installation & Safe Testing Instructions

1. **Start OWASP Juice Shop bound strictly to loopback (`127.0.0.1`):**
   ```bash
   docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
   ```
   Verify in your browser at `http://localhost:3000`.
2. **Launch OWASP ZAP:** Configure manual proxy (`127.0.0.1:8080`) and restrict context scope strictly to `http://localhost:3000/*`.
3. **Configure Postman:** Create a local environment with `baseUrl = http://localhost:3000` and execute `TC-05` and `TC-08` collections (cap runner to ≤30 requests).
4. **Launch Wireshark:** Capture on the **Loopback Adapter** with filter `tcp.port == 3000` to compare plaintext HTTP headers/tokens against TLS-encrypted behavior.
5. **Document Evidence:** Capture screenshots into `Web-API-Security/evidence/` and replace `[PENDING MANUAL EXECUTION]` fields inside the assessment documents.

---

## Final Academic Report

Read the complete consolidated 18-section report: **[Report/Task-3-Final-Report.md](Report/Task-3-Final-Report.md)**

Also see:
- [Security Remediation Roadmap (Phases 1–6)](Remediation/security-remediation-roadmap.md)
- [Threat Model (STRIDE)](Threat-Model/threat-model.md) & [Risk Register (14 Risks)](Threat-Model/risk-register.md)

---

## References

See the full bibliography of OWASP, NIST, RFC, MITRE, CISA, and Wazuh references in [References/references.md](References/references.md).

---

## Ethical & Legal Disclaimer

This project is strictly for **academic, educational, and defensive portfolio purposes**. **SecureCloud SaaS Platform** is a fictional organization and architecture. All practical security testing instructions target **local, self-hosted, intentionally vulnerable training software (OWASP Juice Shop)** bound to `127.0.0.1`. Unauthorized scanning, probing, or exploitation of public websites, third-party SaaS applications, or systems without explicit written permission is illegal and strictly prohibited. Illustrative sample logs and SIEM alerts contain synthetic data only.
