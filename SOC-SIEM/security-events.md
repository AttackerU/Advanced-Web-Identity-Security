# Security Events Catalog — SecureCloud SaaS Platform

> **Document ID:** `SC-SOC-002` | **Version:** `1.0`  
> **Related:** [soc-siem-architecture.md](soc-siem-architecture.md) | [detection-use-cases.md](detection-use-cases.md) | [sample-alerts.md](sample-alerts.md)

---

## 1. Monitored Security Event Taxonomy (12 Events)

All events emit **structured UTF-8 JSON** synchronized to UTC via NTP. Passwords, bearer JWTs, refresh cookies, API keys, and raw MFA seeds are **strictly redacted** prior to logging.

| Event ID | Security Event Name | Source Component | Required Log Fields | Base Severity | Linked Use Cases |
| --- | --- | --- | --- | :---: | --- |
| `EVT-01` | **Successful Login** | `CMP-05` AuthN Service | `timestamp`, `user_id`, `tenant_id`, `src_ip`, `geo_country`, `mfa_method`, `user_agent`, `session_id` | Info (3) | `UC-03` |
| `EVT-02` | **Failed Login** | `CMP-05` AuthN Service | `timestamp`, `target_user_hash`, `src_ip`, `failure_reason`, `user_agent`, `attempt_count` | Low (5) | `UC-01`, `UC-03` |
| `EVT-03` | **Repeated Login Failures** | `CMP-05` AuthN / `CMP-09` Redis | `timestamp`, `target_user_hash`, `src_ip`, `fail_count`, `window_sec`, `lockout_applied` | High (10) | `UC-01`, `UC-03` |
| `EVT-04` | **Password Reset Request / Complete** | `CMP-05` AuthN Service | `timestamp`, `user_id`, `src_ip`, `stage` (`requested`/`completed`), `sessions_revoked` | Medium (6) | `UC-03` |
| `EVT-05` | **New User Registration** | `CMP-05` AuthN / `CMP-07` API | `timestamp`, `user_id`, `tenant_id`, `src_ip`, `signup_method`, `email_domain`, `role_assigned` | Info (3) | `UC-04` |
| `EVT-06` | **Privilege Escalation / Role Change** | `CMP-06` AuthZ / `CMP-07` Admin API | `timestamp`, `actor_id`, `target_user_id`, `old_role`, `new_role`, `ticket_id`, `src_ip`, `approved_by` | Critical (12) | `UC-02` |
| `EVT-07` | **Unauthorized API Access (`401`/`403`)** | `CMP-04` Gateway / `CMP-07` API | `timestamp`, `user_id`, `tenant_id`, `src_ip`, `http_method`, `route`, `target_id`, `status_code`, `reason` | Medium (7) | `UC-04` |
| `EVT-08` | **Database Errors & Query Anomalies** | `CMP-08` PostgreSQL / `CMP-07` API | `timestamp`, `service`, `sql_state`, `error_category`, `query_fingerprint`, `user_id`, `correlation_id` | Medium (7) | `UC-04`, SQLi Hunt |
| `EVT-09` | **Suspicious File Uploads** | `WORKER` Upload & AV Scanner | `timestamp`, `user_id`, `tenant_id`, `filename_sanitized`, `declared_mime`, `magic_mime`, `sha256`, `av_verdict`, `size_bytes` | High (10) | `UC-06` |
| `EVT-10` | **Unusual Outbound Network Traffic** | VPC Flow Logs / Egress Firewall | `timestamp`, `src_host`, `dst_ip`, `dst_port`, `dst_domain`, `bytes_out`, `protocol`, `action` (`ALLOW`/`DENY`) | High (10) | `UC-05` |
| `EVT-11` | **Bulk Data Export / Mass Deletion** *(Bonus)* | `CMP-07` REST API / `CMP-10` Storage | `timestamp`, `user_id`, `tenant_id`, `record_count`, `bytes_transferred`, `export_format`, `src_ip` | High (9) | `UC-05` |
| `EVT-12` | **IAM / KMS / Cloud Config Change** *(Bonus)* | Cloud Audit Trail (`CMP-10`) | `timestamp`, `actor_iam`, `api_action`, `resource_arn`, `region`, `mfa_used`, `change_summary` | High (10) | `UC-02` |

---

## 2. Standardized Normalized Event Schema (Illustrative JSON)

> *Illustrative Example — Synthetic Log Record (No real user or production data)*

```json
{
  "timestamp": "2026-12-19T14:22:08.412Z",
  "event_id": "EVT-07",
  "service": "securecloud-api",
  "environment": "production",
  "severity": "medium",
  "correlation_id": "req-91d4c2a8-7b11-4f90-a61e-34b9c02d8e51",
  "actor": {
    "user_id": "usr_7f21a9",
    "tenant_id": "tnt_alpha01",
    "role": "ROL-05",
    "src_ip": "198.51.100.42",
    "geo_country": "IN"
  },
  "http": {
    "method": "GET",
    "route": "/api/v1/tenants/{tid}/documents/{docId}",
    "status_code": 403
  },
  "outcome": "denied",
  "reason": "tenant_mismatch_bola_guard"
}
```

---

## 3. Sensitive Data Redaction Policy

The following fields **must never appear in plaintext** inside SIEM or application logs:
- `password`, `password_confirm`, `current_password`, `new_password`
- `Authorization` header values (`Bearer ...`), `Cookie` / `Set-Cookie` session values
- `totp_secret`, `recovery_code`, `private_key`, `api_key`, `webhook_secret`, `reset_token`
- Full credit card numbers (PAN/CVV), government IDs, or full customer document bodies
