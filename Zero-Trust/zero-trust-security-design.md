# Zero Trust Security Architecture — SecureCloud SaaS Platform

> **Document ID:** `SC-ZT-001` | **Version:** `1.0` | **Standards:** NIST SP 800-207 (Zero Trust Architecture), CISA Zero Trust Maturity Model v2.0  
> **Companion Diagram:** [zero-trust-architecture.png](../Architecture/zero-trust-architecture.png) | **IAM:** [identity-access-management.md](../IAM-RBAC-MFA/identity-access-management.md) | **SIEM:** [soc-siem-architecture.md](../SOC-SIEM/soc-siem-architecture.md)

---

## 1. Zero Trust Architectural Overview

Traditional perimeter-based ("castle-and-moat") networks grant excessive implicit trust to any user or service located inside a corporate VPN or VPC. **SecureCloud SaaS Platform** replaces implicit network trust with a **NIST SP 800-207 Zero Trust Architecture (ZTA)** grounded in:

- **Never trust, always verify** — authenticate and authorize every single request explicitly regardless of network origin.
- **Assume breach** — minimize blast radius via micro-segmentation, short-lived credentials, and encrypted data isolation.
- **Least-privilege access** — grant minimum scoped permissions only for the duration needed (JIT/ephemeral).
- **Continuous authentication & monitoring** — re-evaluate session risk dynamically using device posture, GeoIP, and Wazuh SIEM signals.

![SecureCloud Zero Trust Security Architecture](../Architecture/zero-trust-architecture.png)

*Figure 4: NIST SP 800-207 Zero Trust control plane, Policy Enforcement Points (PEP), telemetry signals, and micro-segmented protected resources.*

---

## 2. Core Zero Trust Components (NIST SP 800-207)

| Component | SecureCloud Implementation | Role in Request Evaluation |
| --- | --- | --- |
| **Policy Engine (PE / PDP)** | Centralized Authorization Service (`CMP-06`) + Risk Engine | Evaluates identity, role, device compliance, GeoIP, and Wazuh anomaly score → `Allow`, `Step-Up MFA`, or `Deny` |
| **Policy Administrator (PA)** | Identity Provider / Token Service (`CMP-05`) & Service Mesh Control Plane | Issues or revokes short-lived JWTs and mTLS certificates; instructs PEPs to open/close session paths |
| **PEP-1: Identity-Aware Proxy (IAP)** | Edge Zero Trust proxy protecting Admin, SIEM & internal dev consoles | Enforces phishing-resistant MFA + managed device posture before routing traffic |
| **PEP-2: API Gateway** | Central REST API mediator (`CMP-04`) | Validates JWT claims, OpenAPI schemas, tenant scope, and per-user rate limits on every call |
| **PEP-3: Service Mesh Sidecar** | Envoy / mutual TLS sidecar inside app compute VPC (`TB-03`) | Authenticates east-west microservice calls via SPIFFE workload identities + L7 allowlists |

---

## 3. Application of Zero Trust Across All Seven Pillars

| Pillar | Zero Trust Principle Applied | Concrete SecureCloud Controls |
| --- | --- | --- |
| **1. Users** | Identity as the primary perimeter; zero standing privilege | Phishing-resistant MFA (`FIDO2/WebAuthn`), RBAC + tenant ABAC, JIT Privileged Access Management (`ROL-01`), quarterly access reviews, continuous risk-based re-auth |
| **2. Devices** | Device health determines access level (not just password) | MDM enrollment for employee/admin laptops, full-disk encryption, OS patch currency check, active EDR health attestation, block unmanaged devices from `/admin` & SIEM consoles |
| **3. Applications** | Per-application authentication & isolation (no flat SSO blast radius) | Identity-Aware Proxy (IAP) per internal app, CSP + SRI hardening on SPA (`CMP-03`), dedicated namespaces/containers, separate prod/staging apps |
| **4. APIs** | Explicit per-request authorization at object & function layers | OAuth 2.0/OIDC Bearer JWT (15m TTL), PDP BOLA/BFLA checks on every route, OpenAPI request/response validation, Redis rate limiting, zero implicit trust of client-supplied `tenant_id` |
| **5. Networks** | Micro-segmentation replacing flat corporate/VPC trust | Default-deny firewalls & Kubernetes `NetworkPolicy`, separate subnets per zone (`TB-01`–`TB-06`), eliminate broad VPN access, encrypted TLS 1.3 / mTLS transport everywhere |
| **6. Cloud Workloads** | Short-lived cryptographic workload identity; immutable infrastructure | SPIFFE/mTLS certificates (24h TTL), short-lived IAM workload roles (no static access keys), read-only non-root containers, IMDSv2, egress FQDN allowlists |
| **7. Databases** | Assume app tier could be compromised; enforce isolation at storage layer | No public IPs, TLS 1.3 connections only, PostgreSQL **Row-Level Security (RLS)** keyed to tenant ID, least-privilege DB roles per service, AES-256 KMS encryption at rest |

---

## 4. Conditional Access Policy Matrix

| User / Role | Device Posture | Network / Risk Signal | Resulting Access Decision |
| --- | --- | --- | --- |
| `ROL-05` Standard User | Any modern browser | Low risk, known GeoIP | **ALLOW** (Normal MFA session) |
| `ROL-05` Standard User | Unknown device / new country | Medium risk (travel / VPN) | **STEP-UP MFA** + notify user (`EVT-01`) |
| `ROL-05` Standard User | Any | High risk (preceding brute force / `UC-01`) | **DENY + LOCK + ALERT** (`UC-03`) |
| `ROL-01` / `ROL-02` Admin | Unmanaged / non-compliant laptop | Any network | **DENY** (Admin console blocked) |
| `ROL-01` / `ROL-02` Admin | MDM-compliant + EDR healthy | Corp / Remote + valid JIT ticket | **ALLOW** (FIDO2 MFA, 1-hr JIT session) |
| `ROL-04` Developer | MDM-compliant | Staging / Dev API | **ALLOW** (Prod DB access **ALWAYS DENY**) |
| Service Workload (`API`) | Valid SPIFFE mTLS cert (<24h) | Authorized L7 peer route | **ALLOW** (Unauthorized peer route **DENY**) |

---

## 5. Continuous Monitoring & Micro-Segmentation Rules

```mermaid
flowchart TB
    subgraph NS_EDGE["Namespace: edge-dmz"]
        GW["API Gateway"]
    end
    subgraph NS_ID["Namespace: identity"]
        IDP["AuthN / AuthZ"]
    end
    subgraph NS_APP["Namespace: app-core"]
        API["REST API"]
        SCAN["AV Scanner"]
    end
    subgraph NS_DATA["Namespace: data-isolated"]
        DB[("PostgreSQL (RLS)")]
    end
    subgraph NS_SEC["Account: secops-siem (TB-06)"]
        SIEM["Wazuh SIEM"]
    end

    GW -->|"ALLOW: TCP 8443 mTLS"| API
    GW -->|"ALLOW: TCP 8443 mTLS"| IDP
    API -->|"ALLOW: TCP 8443 mTLS"| IDP
    API -->|"ALLOW: TCP 5432 TLS"| DB
    API -.->|"DENY: Direct Internet / Metadata"| X["Blocked by Egress Policy"]
    SCAN -.->|"DENY: Direct DB Access"| DB
    API -.->|"ALLOW: One-Way mTLS"| SIEM
```

### Continuous Feedback Loop
1. **Signal Collection:** Wazuh SIEM continuously scores user, device, API, and egress telemetry.
2. **Dynamic Revocation:** When a Critical alert triggers (`UC-02`, `UC-03`, `UC-05`), the Policy Administrator immediately adds the user's `jti` / session family to the Redis revocation list and notifies PEPs.
3. **Verification:** Even already-established sessions terminate at the next token/policy check—no attacker persists inside the environment.
