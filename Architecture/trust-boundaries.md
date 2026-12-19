# Trust Boundaries — SecureCloud SaaS Platform

> **Document ID:** `SC-ARCH-003` | **Version:** `1.0`  
> **Related:** [application-architecture.md](application-architecture.md) | [data-flow-diagram.md](data-flow-diagram.md) | [threat-model.md](../Threat-Model/threat-model.md)

---

## 1. Definition of Trust Boundaries

A **trust boundary** represents an architectural perimeter where the level of privilege, data sensitivity, identity assurance, or control ownership changes. Every data flow crossing a trust boundary **must** be explicitly authenticated, authorized, validated, encrypted, and logged.

---

## 2. Trust Boundary Catalog

| Boundary ID | Boundary Name | Lower-Trust Side | Higher-Trust Side | Assets Protected | Mandatory Controls |
| --- | --- | --- | --- | --- | --- |
| `TB-01` | **Internet to Edge DMZ** | Public Internet, user browsers, anonymous bots, partner APIs | CDN, WAF, Web Frontend, API Gateway | Public availability, API surface, client sessions | TLS 1.3, HSTS, DDoS shield, OWASP WAF CRS, rate limiting, strict CORS, CSP headers |
| `TB-02` | **Edge DMZ to Identity Zone** | Unauthenticated/pre-authenticated edge traffic | Authentication Service (IdP), Authorization Service (PDP) | Credentials, MFA seeds, signing keys, RBAC policies | mTLS, PKCE, Argon2id, brute-force lockout, account enumeration defense, isolated DB credentials |
| `TB-03` | **Edge DMZ to Application Compute** | Filtered HTTP requests carrying client JWTs | Private REST API microservices & async workers | Business logic, multi-tenant API endpoints, upload pipeline | Gateway JWT validation, OpenAPI schema validation, mTLS service mesh, request size caps |
| `TB-04` | **Application Compute to Data Tier** | Microservice runtime containers | PostgreSQL primary DB, Redis cache/revocation store | Customer PII, tenant records, hashed passwords, sessions | Private subnets (no NAT/IGW), parameterized SQL, PostgreSQL RLS, TLS, AES-256 encryption at rest |
| `TB-05` | **Application Compute to Cloud Services** | Application workloads & background scanners | Object Storage, Cloud KMS, Secrets Manager, Email/SMS API | Customer documents, DEKs, API secrets, billing tokens | Short-lived IAM workload roles, VPC endpoints, SSE-KMS, malware scanning, egress allowlists |
| `TB-06` | **Production Workloads to SecOps / SIEM** | Production app/edge/data hosts (potentially compromised) | Isolated Log Pipeline, Wazuh SIEM, SOC consoles | Security logs, audit trail integrity, correlation rules | One-way mTLS ingestion, separate cloud account, WORM/append-only storage, admin MFA + PAM |

---

## 3. Trust Boundary Visual Summary

```mermaid
flowchart TB
    EXT["Zone 0: Untrusted Public Internet"]
    subgraph TB01["TB-01: Edge DMZ Boundary"]
        DMZ["Zone 1: WAF / CDN / SPA / API Gateway"]
    end
    subgraph TB02["TB-02: Identity Boundary"]
        ID["Zone 2: AuthN (OIDC/MFA) & AuthZ (RBAC/ABAC)"]
    end
    subgraph TB03["TB-03: Application Boundary"]
        APP["Zone 3: REST API Backend & Async Scanner"]
    end
    subgraph TB04["TB-04: Data Isolation Boundary"]
        DATA["Zone 4: PostgreSQL (RLS) & Redis"]
    end
    subgraph TB05["TB-05: Cloud Service Boundary"]
        CLOUD["Zone 5: Object Storage, KMS, Secrets"]
    end
    subgraph TB06["TB-06: Security Operations Boundary"]
        SOC["Zone 6: Log Pipeline & Wazuh SIEM"]
    end

    EXT ==>|"TLS 1.3 + WAF + Rate Limit"| DMZ
    DMZ ==>|"mTLS + PKCE + Throttling"| ID
    DMZ ==>|"mTLS + Validated JWT"| APP
    APP ==>|"mTLS + PDP Check"| ID
    APP ==>|"TLS + Prepared SQL + RLS"| DATA
    APP ==>|"IAM Role + VPC Endpoint"| CLOUD
    DMZ -.->|"One-way mTLS Telemetry"| SOC
    ID -.->|"One-way mTLS Telemetry"| SOC
    APP -.->|"One-way mTLS Telemetry"| SOC
    DATA -.->|"One-way mTLS Telemetry"| SOC
```

---

## 4. Assumptions & Failure-Mode Design

| Trust Boundary | What If This Boundary Is Breached? | Secondary Containment (Blast-Radius Reduction) |
| --- | --- | --- |
| `TB-01` breached (WAF bypass) | Attacker reaches API Gateway directly | Gateway enforces schema validation, rate limits, JWT checks, and origin-lock headers rejecting non-CDN traffic |
| `TB-02` breached (stolen password) | Attacker holds valid user password | MFA requirement, impossible-travel/new-device alerts, short token TTL, and account lockout block takeover |
| `TB-03` breached (compromised API pod) | Attacker executes code in one microservice | Non-root read-only container, egress deny-by-default, mTLS restricts lateral calls, RLS limits DB exposure |
| `TB-04` breached (DB snapshot leak) | Attacker obtains raw database backup | AES-256 KMS encryption prevents plaintext reading without KMS decrypt IAM permission; passwords are Argon2id |
| `TB-05` breached (malicious upload) | Attacker uploads malware or script file | Isolated scanner quarantines file; Object Storage blocks execution; downloads use `Content-Disposition: attachment` |
| `TB-06` breached (prod host rooted) | Attacker attempts to delete local logs | Production hosts have **write-only** forward access to an isolated SecOps cloud account; deletion is impossible |

---

## 5. Boundary Enforcement Checklist

- [ ] No database (`TB-04`) or internal microservice (`TB-03`) has a public IP address or direct Internet route.
- [ ] API Gateway origin accepts traffic **only** from WAF/CDN signed edge certificates (`TB-01`).
- [ ] Every cross-tenant API request enforces **both** AuthZ Service decision (`TB-02`) and PostgreSQL RLS (`TB-04`).
- [ ] Production IAM roles cannot read or delete historical logs stored inside `TB-06`.
- [ ] Third-party outbound calls (`E3`) are restricted to an explicit DNS/FQDN egress allowlist to limit SSRF (`TB-05`).
- [ ] All cryptographic keys and database credentials are fetched dynamically from Secrets Manager/KMS (`TB-05`), never stored in container images or source code.
