# Data Flow Diagram (DFD) — SecureCloud SaaS Platform

> **Document ID:** `SC-ARCH-002` | **Version:** `1.0`  
> **Companion Diagram:** [data-flow-diagram.png](data-flow-diagram.png) | **Architecture:** [application-architecture.md](application-architecture.md) | **Trust Boundaries:** [trust-boundaries.md](trust-boundaries.md)

---

## 1. Purpose & Methodology

This Data Flow Diagram (DFD) documents how requests, identity assertions, tenant business data, cloud objects, and security telemetry traverse **SecureCloud SaaS Platform**. It uses standard **DFD notation** aligned with **Microsoft STRIDE Threat Modelling**:

- **External Entities** (Rectangles): Users, external IdPs, API partners, notification/payment providers
- **Processes** (Rounded Boxes): Edge/WAF, Web Frontend, API Gateway, AuthN, AuthZ, REST API Backend, Upload Scanner, Log Collector, Wazuh SIEM
- **Data Stores** (Cylinders): PostgreSQL Primary DB, Redis Cache/Session Store, Object Storage, Cloud KMS/Secrets, SIEM Indexer
- **Trust Boundaries** (Dashed Boxes): `TB-01` through `TB-06`

![SecureCloud SaaS Platform Data Flow Diagram](data-flow-diagram.png)

*Figure 2: Level-1 Data Flow Diagram with numbered flows (`DF-01`–`DF-14`) and trust boundaries (`TB-01`–`TB-06`).*

---

## 2. Mermaid Level-1 Data Flow Diagram

```mermaid
flowchart LR
    %% External Entities
    E1["External User<br/>(Browser)"]
    E2["Partner / API Client"]
    E3["Payment & Email/SMS<br/>Providers"]

    %% Trust Boundary 1: Edge
    subgraph TB1["TB-01: Internet / Edge DMZ"]
        P1(["1.0 WAF & CDN Edge"])
        P2(["2.0 API Gateway"])
    end

    %% Trust Boundary 2: Identity
    subgraph TB2["TB-02: Identity Services"]
        P3(["3.0 AuthN Service<br/>(OIDC + MFA)"])
        P4(["4.0 AuthZ Service<br/>(RBAC / ABAC)"])
    end

    %% Trust Boundary 3: Core Application
    subgraph TB3["TB-03: Application Compute"]
        P5(["5.0 REST API Backend"])
        P6(["6.0 Upload & Malware<br/>Scanner"])
    end

    %% Trust Boundary 4: Data Tier
    subgraph TB4["TB-04: Isolated Data Tier"]
        D1[("D1: PostgreSQL<br/>(Users · Tenants · Data)")]
        D2[("D2: Redis Store<br/>(Sessions · Rate Limits)")]
    end

    %% Trust Boundary 5: Cloud Services
    subgraph TB5["TB-05: Cloud Managed Services"]
        D3[("D3: Object Storage<br/>(Encrypted Blobs)")]
        D4[("D4: KMS & Secrets<br/>Manager")]
    end

    %% Trust Boundary 6: SecOps
    subgraph TB6["TB-06: SOC / SIEM Zone"]
        P7(["7.0 Log Pipeline"])
        D5[("D5: Wazuh SIEM<br/>Indexer & Alerts")]
    end

    E1 -->|"DF-01: HTTPS Login & UI"| P1
    E2 -->|"DF-02: HTTPS REST + Bearer"| P1
    P1 -->|"DF-03: Filtered Requests"| P2
    P2 -->|"DF-04: AuthN + PKCE"| P3
    P3 -->|"DF-05: Verify Hash / Read"| D1
    P3 -->|"DF-06: Store Revocation / OTP"| D2
    P3 -->|"DF-07: Send MFA / Reset"| E3
    P2 -->|"DF-08: mTLS + JWT"| P5
    P5 -->|"DF-09: Policy Check"| P4
    P5 -->|"DF-10: Parameterized SQL"| D1
    P5 -->|"DF-11: File Quarantine"| P6
    P6 -->|"DF-12: Verified Blob SSE-KMS"| D3
    P5 -->|"DF-13: Secrets / Billing Webhook"| D4
    P5 -.->|"DF-14: Audit & Security Logs"| P7
    P3 -.->|"DF-14: Auth Events"| P7
    P2 -.->|"DF-14: API Access Logs"| P7
    D1 -.->|"DF-14: DB Audit Logs"| P7
    P7 -->|"mTLS Ingest"| D5
```

---

## 3. Data Flow Inventory

| Flow ID | Source | Destination | Data Carried | Protocol & Protection | Boundary Crossed | Sensitivity |
| --- | --- | --- | --- | --- | --- | --- |
| `DF-01` | Browser Client (`E1`) | WAF / Edge (`P1`) | UI requests, login credentials, CSRF token, session cookie | HTTPS / TLS 1.3, HSTS | `TB-01` | **Critical** |
| `DF-02` | API Client (`E2`) | WAF / Edge (`P1`) | JSON REST payloads, OAuth 2.0 Bearer JWT | HTTPS / TLS 1.3, Rate Limit | `TB-01` | **High** |
| `DF-03` | WAF / Edge (`P1`) | API Gateway (`P2`) | Scrubbed HTTP requests, client IP (`X-Forwarded-For` verified) | TLS 1.3 / mTLS | Internal DMZ | **High** |
| `DF-04` | API Gateway (`P2`) | AuthN Service (`P3`) | Login request, PKCE verifier, MFA challenge response | mTLS, JSON schema validation | `TB-02` | **Critical** |
| `DF-05` | AuthN Service (`P3`) | PostgreSQL (`D1`) | User lookup, Argon2id password hash, MFA seed reference | TLS 1.3, least-priv DB role | `TB-04` | **Critical** |
| `DF-06` | AuthN Service (`P3`) | Redis Store (`D2`) | Refresh session IDs, revoked JTI entries, failed-login counters | TLS + AUTH, short TTL | `TB-04` | **High** |
| `DF-07` | AuthN Service (`P3`) | Email/SMS Provider (`E3`) | One-time password reset token, MFA notification, security alert | HTTPS / TLS 1.2+, API key | External Egress | **High** |
| `DF-08` | API Gateway (`P2`) | REST API Backend (`P5`) | Authenticated API payload, validated JWT claims, trace ID | mTLS, OpenAPI validation | `TB-03` | **High** |
| `DF-09` | REST API Backend (`P5`) | AuthZ Service (`P4`) | Subject role, tenant ID, target resource ID, HTTP action | mTLS, deny-by-default PDP | `TB-02` / `TB-03` | **High** |
| `DF-10` | REST API Backend (`P5`) | PostgreSQL (`D1`) | Parameterized SQL CRUD queries, tenant-scoped RLS context | TLS 1.3, prepared statements | `TB-04` | **Critical** |
| `DF-11` | REST API Backend (`P5`) | Upload Scanner (`P6`) | Unverified user-uploaded file bytes, MIME metadata, tenant tag | Internal encrypted queue | `TB-03` | **High** |
| `DF-12` | Upload Scanner (`P6`) | Object Storage (`D3`) | Malware-scanned files, SHA-256 digest, KMS encryption context | Private endpoint, SSE-KMS | `TB-05` | **High** |
| `DF-13` | REST API Backend (`P5`) | KMS / Secrets (`D4`) | Secret retrieval, DEK unwrap requests, signed webhook checks | IAM Role + VPC Endpoint | `TB-05` | **Critical** |
| `DF-14` | All Tiers (`P1`–`D1`) | Log Pipeline → Wazuh (`D5`) | Structured JSON security, auth, access, error & audit events | Mutual TLS, PII redaction | `TB-06` | **High** |

---

## 4. Detailed Authentication & Token Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Browser
    participant WAF as WAF + API Gateway
    participant IdP as AuthN Service (OIDC)
    participant DB as PostgreSQL / Redis
    participant API as REST API Backend
    participant PDP as AuthZ Service
    participant SIEM as Wazuh SIEM

    User->>WAF: POST /api/v1/auth/login (email, password, PKCE challenge)
    WAF->>IdP: Forward scrubbed request (mTLS)
    IdP->>DB: Fetch user record + Argon2id hash
    DB-->>IdP: User record + MFA status
    IdP->>IdP: Verify Argon2id hash (constant-time)
    IdP-->>User: 200 MFA_REQUIRED (short-lived challenge token)
    IdP--)SIEM: Emit EVT-01/EVT-02 (primary auth result)
    User->>WAF: POST /api/v1/auth/mfa/verify (TOTP / WebAuthn assertion)
    WAF->>IdP: Forward MFA proof
    IdP->>DB: Store refresh session & reset failure counter
    IdP-->>User: JWT Access Token (15m) + HttpOnly Secure Refresh Cookie
    IdP--)SIEM: Emit EVT-01 (MFA login success)

    User->>WAF: GET /api/v1/tenants/{tid}/documents/{docId} (Bearer JWT)
    WAF->>WAF: Validate JWT signature, exp, iss, aud, rate limit
    WAF->>API: Forward request + X-Correlation-ID (mTLS)
    API->>PDP: Authorize(sub, role, tenant_id, action=READ, resource=docId)
    PDP-->>API: ALLOW (tenant matches & RBAC granted)
    API->>DB: SELECT with RLS tenant_id binding
    DB-->>API: Encrypted document metadata
    API-->>User: 200 OK (sanitized JSON DTO)
    API--)SIEM: Emit audit telemetry
```

---

## 5. Key Data-Flow Risk Highlights

- **Cross-Tenant Leakage (`DF-10`):** Mitigated by binding PostgreSQL Row-Level Security (`SET app.current_tenant`) on every transaction alongside PDP authorization (`DF-09`).
- **Malicious File Upload (`DF-11`–`DF-12`):** Mitigated by quarantine staging, magic-byte inspection, antivirus scanning, size limits, renamed UUID keys, and non-executable `Content-Disposition: attachment` delivery.
- **Credential Exposure (`DF-01`, `DF-04`, `DF-05`):** Mitigated via TLS 1.3 end-to-end encryption, `Argon2id` hashing, never logging request bodies containing passwords/tokens, and short-lived MFA challenges.
- **Webhook & Callback Forgery (`DF-07`, `DF-13`):** Outbound notifications use private API credentials from Secrets Manager; inbound payment webhooks enforce HMAC-SHA256 signature and timestamp replay windows.
- **Log Tampering / Blind Spots (`DF-14`):** Logs stream asynchronously over mTLS to a dedicated Security Operations account (`TB-06`) with append-only retention.
