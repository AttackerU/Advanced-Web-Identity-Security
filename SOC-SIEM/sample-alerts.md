# Sample SIEM Alerts — Illustrative Reference Examples

> **Document ID:** `SC-SOC-004` | **Version:** `1.0`  
> **Related:** [soc-siem-architecture.md](soc-siem-architecture.md) | [security-events.md](security-events.md) | [detection-use-cases.md](detection-use-cases.md)

> [!CAUTION]
> **Illustrative / Synthetic Data Notice:** Every alert JSON payload below is a **synthetic design example** created to demonstrate expected Wazuh alert structure and SOC triage workflow. All IP addresses use RFC 5737 documentation ranges (`198.51.100.0/24`, `203.0.113.0/24`) and fictional tenant/user IDs. **These are NOT real security incidents or live scan outputs.**

---

## `ALT-01` — Brute-Force Login Detection (`UC-01` / Rule `100102`)

```json
{
  "timestamp": "2026-12-19T09:14:22.104Z",
  "rule": {
    "id": "100102",
    "level": 10,
    "description": "SecureCloud UC-01: Brute-force login suspected (5+ failures in 2 min)",
    "mitre": { "id": ["T1110"], "tactic": ["Credential Access"] }
  },
  "data": {
    "event_id": "EVT-03",
    "service": "securecloud-authn",
    "actor": {
      "src_ip": "198.51.100.77",
      "geo_country": "XX",
      "target_user_hash": "sha256:9f86d081884c7d65..."
    },
    "fail_count": 7,
    "window_sec": 120,
    "lockout_applied": true
  },
  "label": "SYNTHETIC_ILLUSTRATIVE_EXAMPLE"
}
```
**L1 Triage Action:** Confirmed Redis lockout engaged; check whether IP also triggers `EVT-01` success (`UC-03`).

---

## `ALT-02` — Unapproved Privilege Escalation (`UC-02` / Rule `100110`)

```json
{
  "timestamp": "2026-12-19T11:03:45.882Z",
  "rule": {
    "id": "100110",
    "level": 13,
    "description": "SecureCloud UC-02: Privileged role assigned without approval metadata",
    "mitre": { "id": ["T1098"], "tactic": ["Persistence", "Privilege Escalation"] }
  },
  "data": {
    "event_id": "EVT-06",
    "service": "securecloud-authz",
    "actor": { "user_id": "usr_3a91c0", "role": "ROL-03", "src_ip": "203.0.113.19" },
    "target_user_id": "usr_3a91c0",
    "old_role": "ROL-03",
    "new_role": "ROL-01",
    "ticket_id": null,
    "approved_by": null
  },
  "label": "SYNTHETIC_ILLUSTRATIVE_EXAMPLE"
}
```
**L1 Triage Action:** **CRITICAL** — Self-promotion to `ROL-01` with missing ticket/approval; escalate immediately to `ROL-02` IR lead and revoke sessions.

---

## `ALT-03` — Possible Account Takeover (`UC-03` / Rule `100120`)

```json
{
  "timestamp": "2026-12-19T13:47:11.509Z",
  "rule": {
    "id": "100120",
    "level": 11,
    "description": "SecureCloud UC-03: Possible Account Takeover (Login success after brute-force)",
    "mitre": { "id": ["T1078"], "tactic": ["Initial Access"] }
  },
  "data": {
    "event_id": "EVT-01",
    "actor": { "user_id": "usr_7f21a9", "tenant_id": "tnt_alpha01", "src_ip": "198.51.100.120" },
    "mfa_method": "none_legacy_flag",
    "prior_failures_10m": 6,
    "new_device": true
  },
  "label": "SYNTHETIC_ILLUSTRATIVE_EXAMPLE"
}
```
**L1 Triage Action:** Immediate refresh-token/JTI revocation, force password reset + MFA enrollment, verify with user out-of-band.

---

## `ALT-04` — API BOLA / IDOR Enumeration Burst (`UC-04` / Rule `100130`)

```json
{
  "timestamp": "2026-12-19T15:18:02.317Z",
  "rule": {
    "id": "100130",
    "level": 9,
    "description": "SecureCloud UC-04: Possible BOLA/IDOR enumeration (18 denials across 14 resource IDs)",
    "mitre": { "id": ["T1190"], "tactic": ["Initial Access"] }
  },
  "data": {
    "event_id": "EVT-07",
    "service": "securecloud-api-gateway",
    "actor": { "user_id": "usr_9c44b2", "tenant_id": "tnt_beta02", "role": "ROL-05", "src_ip": "203.0.113.88" },
    "route": "GET /api/v1/tenants/{tid}/documents/{docId}",
    "status_codes": { "403": 18 },
    "distinct_target_ids": 14,
    "window_sec": 300
  },
  "label": "SYNTHETIC_ILLUSTRATIVE_EXAMPLE"
}
```
**L1 Triage Action:** Confirm zero `200 OK` responses cross tenant boundary; throttle/suspend offending token and review PDP logs.

---

## `ALT-05` — Possible Data Exfiltration Spike (`UC-05` / Rule `100140`)

```json
{
  "timestamp": "2026-12-19T18:05:54.991Z",
  "rule": {
    "id": "100140",
    "level": 13,
    "description": "SecureCloud UC-05: Anomalous bulk export (1.4 GB vs 45 MB baseline)",
    "mitre": { "id": ["T1567"], "tactic": ["Exfiltration"] }
  },
  "data": {
    "event_id": "EVT-11",
    "service": "securecloud-api",
    "actor": { "user_id": "usr_5d88e1", "tenant_id": "tnt_gamma03", "src_ip": "198.51.100.205" },
    "bytes_transferred": 1468006400,
    "baseline_30d_bytes": 47185920,
    "record_count": 48200,
    "export_format": "csv"
  },
  "label": "SYNTHETIC_ILLUSTRATIVE_EXAMPLE"
}
```
**L1 Triage Action:** **CRITICAL** — Validate with tenant owner/SOC lead; suspend export token & isolate session until authorized business justification is confirmed.

---

## `ALT-06` — Suspicious File Upload Quarantined (`UC-06` / Rule `100150`)

```json
{
  "timestamp": "2026-12-19T19:29:16.040Z",
  "rule": {
    "id": "100150",
    "level": 10,
    "description": "SecureCloud UC-06: Mismatched MIME & suspicious extension quarantined",
    "mitre": { "id": ["T1105"], "tactic": ["Command and Control"] }
  },
  "data": {
    "event_id": "EVT-09",
    "service": "securecloud-upload-scanner",
    "actor": { "user_id": "usr_2b11f4", "tenant_id": "tnt_alpha01" },
    "filename_sanitized": "invoice.pdf.exe",
    "declared_mime": "application/pdf",
    "magic_mime": "application/x-dosexec",
    "av_verdict": "quarantined_suspicious",
    "size_bytes": 384512
  },
  "label": "SYNTHETIC_ILLUSTRATIVE_EXAMPLE"
}
```
**L1 Triage Action:** Verify file never promoted to Object Storage; enrich SHA-256 against TI feed and review uploader account activity.
