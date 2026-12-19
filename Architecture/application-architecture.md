# Application Architecture — SecureCloud SaaS Platform

> **Document ID:** `SC-ARCH-001` | **Version:** `1.0` | **Classification:** Academic / Portfolio Assessment  
> **Companion Diagram:** [application-architecture.png](application-architecture.png) | **Data Flows:** [data-flow-diagram.md](data-flow-diagram.md) | **Trust Boundaries:** [trust-boundaries.md](trust-boundaries.md)

---

## 1. Architectural Overview

**SecureCloud SaaS Platform** is a fictional, multi-tenant, cloud-native B2B Software-as-a-Service (SaaS) application operated by **SecureCloud Technologies Inc.** It enables enterprise customers to manage cloud workspace projects, collaborative documents, billing subscriptions, team memberships, and compliance audit exports.

The architecture follows a **defense-in-depth, zero-trust-ready, API-first** design separating public edge controls, identity services, core application microservices, encrypted persistence tiers, cloud integrations, and centralized security monitoring.

![SecureCloud SaaS Platform Application Architecture](application-architecture.png)

*Figure 1: Logical and security-zone application architecture of the SecureCloud SaaS Platform.*

---

## 2. Core Architectural Components

| Component ID | Component | Layer / Zone | Primary Function | Key Security Controls |
| --- | --- | --- | --- | --- |
| `CMP-01` | **Client / Web Browser** | External / Untrusted | End-user SPA interaction & REST API consumption | TLS 1.3, CSP, HSTS, `HttpOnly`/`Secure`/`SameSite` cookies, device posture check |
| `CMP-02` | **DNS, CDN & WAF Edge** | Edge / Perimeter | DDoS mitigation, TLS termination, OWASP CRS filtering | Bot protection, geo/rate limits, managed WAF ruleset, TLS 1.2+/1.3 |
| `CMP-03` | **Web Frontend (SPA)** | DMZ / Presentation | React/TypeScript single-page UI delivered as static assets | Subresource Integrity (SRI), output encoding, strict CSP, no embedded secrets |
| `CMP-04` | **API Gateway** | DMZ / Edge Broker | Central REST entrypoint, routing, throttling, JWT pre-validation | Schema validation, per-IP/per-user rate limiting, CORS allowlist, correlation IDs |
| `CMP-05` | **Authentication Service (IdP)** | Identity Tier | OIDC/OAuth 2.0 login, MFA verification, token issuance & revocation | Argon2id hashing, WebAuthn/TOTP MFA, PKCE, short-lived JWTs (15 min), lockout |
| `CMP-06` | **Authorization Service (PDP)** | Identity Tier | Centralized RBAC/ABAC policy decision engine | Deny-by-default, tenant isolation claims, object-level policy checks, audit logs |
| `CMP-07` | **REST API Backend Services** | Private App Subnet | Core business logic (Users, Workspaces, Documents, Billing, Admin) | Parameterized queries, input validation, mTLS service-to-service, strict error handling |
| `CMP-08` | **Primary Database (PostgreSQL)** | Isolated Data Tier | Multi-tenant relational storage (users, roles, metadata, billing) | Encryption at rest (AES-256), RLS (Row-Level Security), TLS in transit, no public IP |
| `CMP-09` | **Cache / Session Store (Redis)** | Isolated Data Tier | Token revocation list, rate-limit counters, ephemeral sessions | AUTH + TLS, private VPC endpoint, TTL expiry, non-PII storage policy |
| `CMP-10` | **Object Storage & Cloud Services** | Cloud Managed Services | Encrypted document blobs, email/SMS delivery, KMS, Secrets Manager | Pre-signed URLs, SSE-KMS, malware scanning on upload, IAM least-privilege roles |
| `CMP-11` | **Centralized Log Pipeline** | Security Ops Tier | Structured JSON log aggregation, parsing, buffering, TLS forwarding | Append-only storage, log integrity hashes, PII redaction, NTP time sync |
| `CMP-12` | **Wazuh SIEM & SOC Platform** | Security Ops Tier | Normalization, correlation rules, alerting, FIM, vulnerability tracking | RBAC-restricted console, 365-day retention, automated SOAR playbooks |

---

## 3. Mermaid System Architecture Diagram

```mermaid
flowchart TB
    subgraph EXT["External / Untrusted Zone (Internet)"]
        USR["Client / Browser<br/>(Standard Users, Admins, Auditors)"]
        MOB["API / CLI Clients<br/>(Third-Party Integrations)"]
    end

    subgraph EDGE["Edge / Perimeter Zone (DMZ)"]
        WAF["CDN + WAF + DDoS Protection<br/>(TLS 1.3 Termination)"]
        WEB["Web Frontend<br/>(Static SPA + Security Headers)"]
        APIGW["API Gateway<br/>(Routing, Rate Limit, Schema Validation)"]
    end

    subgraph IDZ["Identity & Access Zone (Private Subnet)"]
        AUTHN["Authentication Service<br/>(OIDC/OAuth 2.0, MFA, Argon2id)"]
        AUTHZ["Authorization Service<br/>(RBAC / ABAC Policy Engine)"]
    end

    subgraph APP["Application Compute Zone (Private App Subnet - mTLS)"]
        API["REST API Backend Services<br/>(Users · Projects · Docs · Billing · Admin)"]
        SCAN["Async Upload & Malware Scanner<br/>(Quarantine Worker)"]
    end

    subgraph DATA["Isolated Data Zone (No Internet Route)"]
        DB[("Primary Database<br/>PostgreSQL · AES-256 + RLS")]
        REDIS[("Redis Cache /<br/>Revocation Store")]
    end

    subgraph CLOUD["Cloud Managed Services (Private Endpoints)"]
        OBJ["Object Storage<br/>(SSE-KMS Encrypted Blobs)"]
        KMS["Cloud KMS &<br/>Secrets Manager"]
        NOTIFY["Notification Service<br/>(Email / SMS Gateway)"]
    end

    subgraph SECOPS["Security Operations Zone (Isolated Account/VPC)"]
        LOG["Centralized Log Collector<br/>(OpenTelemetry / Fluent Bit)"]
        SIEM["Wazuh SIEM Manager & Indexer<br/>(Correlation, Alerts, Dashboard)"]
        SOC["SOC Analyst / IR Team<br/>(Case Management & Response)"]
    end

    USR -->|"HTTPS / TLS 1.3"| WAF
    MOB -->|"HTTPS / TLS 1.3"| WAF
    WAF --> WEB
    WAF --> APIGW
    APIGW -->|"AuthN Flow"| AUTHN
    APIGW -->|"Policy Check"| AUTHZ
    APIGW -->|"mTLS + JWT"| API
    API -->|"Verify Claims / PDP"| AUTHZ
    API -->|"TLS + Parameterized SQL"| DB
    API -->|"TLS + AUTH"| REDIS
    API -->|"Queue Scan"| SCAN
    SCAN -->|"Verified Blobs"| OBJ
    API -->|"Pre-signed URLs"| OBJ
    API -->|"Secret / DEK Fetch"| KMS
    AUTHN -->|"MFA OTP / Alerts"| NOTIFY
    API -->|"Credential Hash"| DB

    WAF -.->|"Access / WAF Logs"| LOG
    APIGW -.->|"API Gateway Logs"| LOG
    AUTHN -.->|"Auth / MFA Events"| LOG
    AUTHZ -.->|"Policy Decisions"| LOG
    API -.->|"App & Audit Logs"| LOG
    DB -.->|"DB Audit & Error Logs"| LOG
    OBJ -.->|"Storage Access Logs"| LOG

    LOG -->|"Mutual TLS"| SIEM
    SIEM -->|"Prioritized Alerts"| SOC
```

---

## 4. Authentication & Authorization Flow Summary

1. **User Initiation:** The browser initiates login through the SPA using **Authorization Code Flow with PKCE** (`S256` challenge).
2. **Primary Verification:** Credentials are submitted over TLS 1.3 to the Authentication Service, which verifies the password hash (`Argon2id` + unique salt) against the isolated credential store.
3. **MFA Enforcement:** Upon successful primary authentication, the service challenges the user for a second factor (FIDO2/WebAuthn preferred, TOTP authenticator fallback).
4. **Token Issuance:** The Authentication Service issues a short-lived signed **JWT Access Token** (`RS256` or `ES256`, 15-minute TTL, scoped claims) and a rotating **Refresh Token** stored in an `HttpOnly; Secure; SameSite=Strict` cookie (or opaque session reference in Redis).
5. **Gateway & Backend Verification:** Every REST request presents the access token to the API Gateway (signature, issuer, audience, expiry, revocation check) and then to the backend service, which invokes the Authorization Service to verify **tenant ownership, role permissions (RBAC), and object-level access (BOLA prevention)**.
6. **Audit Telemetry:** Authentication successes, failures, MFA events, token refreshes, and authorization denials emit structured JSON telemetry to the Wazuh SIEM pipeline.

---

## 5. External Connections & Sensitive Data Locations

### 5.1 External Integrations

| Integration | Protocol & Security | Direction | Purpose |
| --- | --- | --- | --- |
| Customer Web Browsers & Admin Portals | HTTPS / TLS 1.3 (`HSTS`) | Inbound | Core SaaS user and administrator access |
| Partner / Enterprise API Clients | HTTPS / TLS 1.3 + OAuth 2.0 / mTLS | Inbound | Programmatic API integration |
| External Enterprise IdP (Optional SAML/OIDC) | SAML 2.0 / OIDC over TLS 1.3 | Bidirectional | Customer Single Sign-On (SSO) federation |
| Email / SMS Delivery Provider | HTTPS / TLS 1.2+ + API Key in Secrets Manager | Outbound | Password reset links, MFA codes, security alerts |
| Payment Processor (Tokenized) | HTTPS / TLS 1.3 + Webhook HMAC-SHA256 | Bidirectional | Subscription billing without storing raw PANs |
| Threat Intelligence / Vulnerability Feeds | HTTPS / TLS 1.3 (Allowlisted Egress) | Outbound | Wazuh CVE / IOC enrichment updates |

### 5.2 Sensitive Data Inventory

| Data Category | Examples | Storage Location | Protection Controls |
| --- | --- | --- | --- |
| **Credentials & MFA Secrets** | Argon2id password hashes, TOTP seeds, WebAuthn public keys | `CMP-08` (isolated auth schema) | Never plaintext; envelope encrypted TOTP seeds via KMS |
| **Session & Token Material** | JWT signing private keys, refresh token hashes | `CMP-10` KMS/HSM; `CMP-09` Redis | Hardware-backed keys, 90-day rotation, instant revocation |
| **Customer PII** | Names, emails, org titles, IP addresses | `CMP-08` PostgreSQL | AES-256 at rest, TLS 1.3 in transit, log masking |
| **Tenant Business Documents** | PDFs, contracts, CSV exports, workspace attachments | `CMP-10` Object Storage | SSE-KMS per-tenant encryption context, malware scan, private ACL |
| **Billing References** | Customer tokens, invoice metadata (no raw card PAN) | `CMP-08` + external PCI vault | Tokenization; reduced PCI-DSS scope |
| **Security & Audit Logs** | Auth events, RBAC changes, API access logs | `CMP-11` / `CMP-12` Wazuh | Append-only WORM storage, RBAC restriction, integrity hashing |

---

## 6. Security Control Points Summary

| Control Point | Location | Controls Enforced |
| --- | --- | --- |
| **CP-01: Edge Protection** | `CMP-02` WAF/CDN | TLS 1.3 termination, DDoS filtering, OWASP CRS, geo/IP rate controls |
| **CP-02: API Mediation** | `CMP-04` API Gateway | JWT pre-validation, request size limits, OpenAPI schema validation, throttling |
| **CP-03: Identity Gate** | `CMP-05` AuthN Service | Argon2id, MFA, brute-force lockout, PKCE, compromised-password screening |
| **CP-04: Policy Enforcement** | `CMP-06` AuthZ Service | Centralized RBAC/ABAC, tenant ID scoping, deny-by-default object checks |
| **CP-05: Transport & Service Mesh** | App VPC | Mutual TLS (mTLS) between microservices, strict network policies |
| **CP-06: Data Isolation** | `CMP-08` / `CMP-10` | AES-256 at rest, PostgreSQL RLS, no public ingress, VPC endpoints |
| **CP-07: Secret Hygiene** | `CMP-10` KMS/Secrets | Dynamic credentials, zero hardcoded secrets, automated rotation |
| **CP-08: Telemetry & Detection** | `CMP-11` / `CMP-12` | Centralized immutable logging, Wazuh correlation rules, SOC triage |

---

## 7. Controlled Assessment Environment Note

To align with ethical and authorized testing rules, all practical hands-on verification procedures described in [`Web-API-Security/`](../Web-API-Security/) use **local, intentionally vulnerable training applications** (e.g., **OWASP Juice Shop** running on `http://localhost:3000`) rather than any live or public SaaS deployment. The SecureCloud SaaS Platform serves as the reference enterprise target architecture for defensive engineering, threat modelling, and academic security evaluation.
