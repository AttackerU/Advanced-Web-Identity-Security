# SOC / SIEM Architecture — Wazuh Platform

> **Document ID:** `SC-SOC-001` | **Version:** `1.0` | **SIEM Platform:** Wazuh (Open-Source XDR & SIEM)  
> **Companion Diagram:** [soc-siem-architecture.png](../Architecture/soc-siem-architecture.png) | **Events:** [security-events.md](security-events.md) | **Use Cases:** [detection-use-cases.md](detection-use-cases.md) | **Alerts:** [sample-alerts.md](sample-alerts.md)

---

## 1. SOC Architecture Overview

The **SecureCloud Security Operations Center (SOC)** runs inside an **isolated Security Operations account/VPC (`TB-06`)** separated from production compute and customer databases. This ensures compromised production workloads cannot tamper with, read, or delete historical security telemetry.

![SecureCloud SOC / SIEM Architecture](../Architecture/soc-siem-architecture.png)

*Figure 3: End-to-end Wazuh SIEM ingestion, normalization, correlation, detection use cases (`UC-01`–`UC-06`), and incident response workflow.*

---

## 2. Pipeline Architecture Stages

| Stage | Components | Function | Security / Reliability Controls |
| --- | --- | --- | --- |
| **1. Log Sources** | WAF/CDN, API Gateway, AuthN/AuthZ (IdP), REST API Backend, PostgreSQL, Redis, Object Storage, Cloud Audit/VPC Flow | Emit security-relevant telemetry covering `EVT-01`–`EVT-12` | Structured JSON schema, UTC timestamps via NTP, sensitive field masking at source |
| **2. Log Collection** | **Wazuh Agents** (Linux/host/FIM/SCA) + **Fluent Bit / OpenTelemetry** (app/container/cloud APIs) | Reliable TLS-encrypted collection with local disk buffering | Write-only ingestion credentials, mTLS client certs, backpressure queues |
| **3. Normalization & Enrichment** | Fluent Bit transforms + Wazuh Decoders (ECS-like JSON fields) | Standardize `src_ip`, `user_id`, `tenant_id`, `event_id`, `action`, `outcome`; enrich GeoIP & threat intel | Redact passwords, cookies, bearer tokens, raw SSN/PANs before indexing |
| **4. SIEM Ingestion & Storage** | **Wazuh Manager** + **Wazuh Indexer** (OpenSearch cluster) | Parse events, apply rulesets (`100100+`), store hot (30d), warm (90d), cold/archive WORM (365d) | Role-based access, SHA-256 index snapshot integrity, S3 Object Lock archive |
| **5. Correlation Rules** | Wazuh XML rule engine (`frequency`, `timeframe`, `same_source_ip`, `same_user`) | Detect multi-event patterns mapped to MITRE ATT&CK tactics (`UC-01`–`UC-06`) | Version-controlled rules in Git, quarterly false-positive tuning |
| **6. Alert Generation** | Wazuh Alerting + Severity Tiers (Low 0–3, Med 4–7, High 8–11, Critical 12–15) | Prioritize actionable incidents and page on-call analysts | Deduplication windows, suppression for approved maintenance |
| **7. Analyst Investigation** | **Wazuh Dashboard** + Threat Hunting + Ticketing (TheHive / Jira) | L1 triage, L2 deep-dive pivot across `correlation_id`, user, IP, and tenant | MFA-protected console via IAP, read-only audit logging of analyst queries |
| **8. Incident Response** | SOAR Playbooks + IR Team (NIST SP 800-61) | Automated/manual containment: revoke JWT JTI, lock account, block IP at WAF, isolate container | Approval gates for disruptive containment; full post-incident review |

---

## 3. Mermaid SIEM Data Pipeline

```mermaid
flowchart LR
    subgraph SRC["Production Sources"]
        S1["WAF & API Gateway"]
        S2["AuthN / AuthZ (IdP)"]
        S3["REST API & Workers"]
        S4["PostgreSQL & Redis"]
        S5["Cloud / VPC Flow"]
    end

    subgraph COL["Collection & Normalization"]
        AG["Wazuh Agents<br/>(FIM · SCA · Host)"]
        FB["Fluent Bit / OTel<br/>(JSON · Redact · Buffer)"]
    end

    subgraph WAZ["Wazuh Core (TB-06 Isolated)"]
        MGR["Wazuh Manager<br/>(Decoders & Rules)"]
        IDX[("Wazuh Indexer<br/>(365d WORM Storage)")]
        DSH["Wazuh Dashboard<br/>(SOC Console + MFA)"]
    end

    subgraph RESP["Response"]
        L1["L1 / L2 Analysts"]
        IR["Incident Response /<br/>SOAR Playbooks"]
    end

    S1 & S2 & S3 & S4 & S5 --> FB
    S3 & S4 --> AG
    FB & AG -->|"One-Way mTLS"| MGR
    MGR --> IDX
    IDX --> DSH
    DSH --> L1
    L1 --> IR
```

---

## 4. Target Retention & SLA Objectives

| Alert Severity | Wazuh Rule Level | Initial Triage SLA | Containment Target | Log Retention Tier |
| --- | :---: | :---: | :---: | --- |
| **Critical** | `12–15` | ≤ 15 minutes (24/7 page) | ≤ 30 minutes | Hot (30d) → Warm (90d) → WORM (365d+) |
| **High** | `8–11` | ≤ 1 hour | ≤ 2 hours | Hot (30d) → Warm (90d) → WORM (365d) |
| **Medium** | `4–7` | ≤ 4 hours (business hrs) | ≤ 24 hours | Hot (30d) → Warm (90d) → WORM (365d) |
| **Low / Informational** | `0–3` | Daily summary / hunting | As needed | Hot (30d) → Cold/Archive (365d) |

---

## 5. Additional Wazuh Capabilities Leveraged

- **File Integrity Monitoring (FIM):** Detects unauthorized edits to `/etc/`, application binaries, TLS certificates, or container configs.
- **Security Configuration Assessment (SCA):** Continuously evaluates CIS Benchmarks for Linux hosts and containers.
- **Vulnerability Detection:** Correlates installed OS/package inventories against CVE feeds to assist `RSK-13` patching.
- **Active Response (Controlled):** Optionally triggers temporary WAF/firewall IP blocks for confirmed high-confidence brute-force (`UC-01`) with allowlisting to prevent self-lockout.
