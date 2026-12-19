# Detection Use Cases & Wazuh Rules — SecureCloud SOC

> **Document ID:** `SC-SOC-003` | **Version:** `1.0` | **SIEM Engine:** Wazuh Manager Custom Ruleset (`100100–100199`)  
> **Related:** [soc-siem-architecture.md](soc-siem-architecture.md) | [security-events.md](security-events.md) | [sample-alerts.md](sample-alerts.md)

> [!NOTE]
> Rules and pseudocode below are **illustrative reference implementations** designed for Wazuh XML custom rule files (`/var/ossec/etc/rules/local_rules.xml`). Thresholds should be tuned against real baseline traffic before enabling automated active response.

---

## 1. Use Case Summary Matrix

| Use Case ID | Name | MITRE ATT&CK | Severity | Primary Events | Rule ID |
| --- | --- | --- | :---: | --- | :---: |
| `UC-01` | **Brute-Force / Credential-Stuffing Login Detection** | `T1110` (Brute Force) | **High (10)** | `EVT-02`, `EVT-03` | `100102` |
| `UC-02` | **Privilege Escalation Detection** | `T1078.004` / `T1098` (Account Manipulation) | **Critical (13)** | `EVT-06`, `EVT-12` | `100110` |
| `UC-03` | **Account Takeover (ATO) Detection** | `T1078` (Valid Accounts) | **High (11)** | `EVT-01`, `EVT-03`, `EVT-04` | `100120` |
| `UC-04` | **API Abuse & BOLA Enumeration Detection** | `T1190` / `T1595` (API Discovery / Abuse) | **Medium–High (9)** | `EVT-05`, `EVT-07`, `EVT-08` | `100130` |
| `UC-05` | **Possible Data Exfiltration Detection** | `T1041` / `T1567` (Exfiltration) | **Critical (13)** | `EVT-10`, `EVT-11` | `100140` |
| `UC-06` | **Suspicious / Malicious File Upload Detection** *(Bonus)* | `T1105` / `T1204` (Malicious File) | **High (10)** | `EVT-09` | `100150` |

---

## 2. Detailed Detection Use Cases

### `UC-01` — Brute-Force Login Detection
- **Detection Objective:** Detect repeated failed login attempts targeting a single account or originating from a single IP (brute force / password spraying).
- **Log Sources:** `CMP-05` Authentication Service (`EVT-02`, `EVT-03`), `CMP-02` WAF, `CMP-09` Redis lockout counter.
- **Detection Logic:** Trigger when ≥ **5 failed login events** (`EVT-02`) share the same `actor.src_ip` or `target_user_hash` within **120 seconds**. Raise to Critical if ≥ 20 distinct target usernames originate from one IP (credential stuffing).
- **Alert Severity:** **High (Wazuh Level 10)**
- **Illustrative Wazuh XML Rule:**
```xml
<group name="securecloud,auth,brute_force,">
  <rule id="100101" level="5">
    <decoded_as>json</decoded_as>
    <field name="event_id">^EVT-02$</field>
    <description>SecureCloud: Failed login attempt detected</description>
  </rule>

  <rule id="100102" level="10" frequency="5" timeframe="120">
    <if_matched_sid>100101</if_matched_sid>
    <same_field>actor.src_ip</same_field>
    <description>SecureCloud UC-01: Brute-force login suspected (5+ failures in 2 min)</description>
    <mitre><id>T1110</id></mitre>
  </rule>
</group>
```
- **Analyst Investigation Steps:** 1. Check whether `src_ip` targets one user or many users (spraying). 2. Inspect threat intel / ASN / VPN reputation. 3. Check whether any `EVT-01` success followed from the same IP or user. 4. Verify whether Redis lockout / HTTP `429` engaged.
- **Recommended Response:** Temporarily block malicious IP at WAF (if high confidence), confirm soft lock on targeted accounts, notify affected user if unusual, and tune rate-limit rules if thresholds were bypassed.

---

### `UC-02` — Privilege Escalation Detection
- **Detection Objective:** Detect unauthorized, unapproved, or anomalous elevation of user roles (e.g., `ROL-05` → `ROL-01`/`ROL-02`/`ROL-03`) or dangerous cloud IAM policy modifications.
- **Log Sources:** `CMP-06` AuthZ PDP (`EVT-06`), `CMP-07` Admin API, Cloud Audit Trail (`EVT-12`).
- **Detection Logic:** Trigger on **any** `EVT-06` where `new_role` is privileged (`ROL-01`, `ROL-02`, `ROL-03`) AND (`approved_by` is missing, OR `actor_id == target_user_id` self-promotion, OR `ticket_id` is blank, OR actor lacks `ROL-01`/`ROL-02`). Also alert on `EVT-12` granting wildcard `*` IAM policies.
- **Alert Severity:** **Critical (Wazuh Level 13)**
- **Illustrative Detection Pseudocode:**
```text
ON event IN [EVT-06, EVT-12]:
  IF event_id == "EVT-06" AND new_role IN ["ROL-01","ROL-02","ROL-03"]:
    IF actor_id == target_user_id OR approved_by IS NULL OR ticket_id IS NULL:
      ALERT(severity="CRITICAL", use_case="UC-02", mitre="T1098")
  IF event_id == "EVT-12" AND api_action IN ["AttachRolePolicy","PutRolePolicy","DisableMFA"]:
    ALERT(severity="CRITICAL", use_case="UC-02", mitre="T1078.004")
```
- **Analyst Investigation Steps:** 1. Validate change against ITSM/change ticket & peer approval. 2. Review all API actions executed by both `actor_id` and `target_user_id` over the prior 2 hours. 3. Check for preceding `EVT-01` anomalies or `EVT-07` unauthorized admin probes.
- **Recommended Response:** Immediately revert unauthorized role change, revoke active JWT/refresh tokens for both actor and target, escalate to Incident Commander & `ROL-02`, perform forensic audit of accessed tenant resources.

---

### `UC-03` — Account Takeover (ATO) Detection
- **Detection Objective:** Detect successful logins that exhibit strong indicators of compromised credentials (brute-force followed by success, impossible travel, or rapid post-login credential/MFA changes).
- **Log Sources:** `CMP-05` AuthN Service (`EVT-01`, `EVT-02`, `EVT-03`, `EVT-04`).
- **Detection Logic:** Correlate **Pattern A:** ≥ 3 `EVT-02` failures followed by `EVT-01` success for the same `user_id` within 10 minutes from a new IP/country; **OR Pattern B:** `EVT-01` from a new GeoIP/ASN followed within 15 minutes by `EVT-04` (password reset) or MFA device removal.
- **Alert Severity:** **High (Wazuh Level 11)** (Critical if privileged role)
- **Illustrative Wazuh XML Rule:**
```xml
<group name="securecloud,auth,ato,">
  <rule id="100120" level="11" timeframe="600">
    <if_sid>100105</if_sid> <!-- EVT-01 Successful Login -->
    <if_matched_sid>100102</if_matched_sid> <!-- Preceded by UC-01 failures -->
    <same_field>actor.user_id</same_field>
    <description>SecureCloud UC-03: Possible Account Takeover (Login success after brute-force)</description>
    <mitre><id>T1078</id></mitre>
  </rule>
</group>
```
- **Analyst Investigation Steps:** 1. Compare login IP, country, device fingerprint, and `mfa_method` against user's 30-day baseline. 2. Check subsequent API calls (exports, email changes, token generation, billing edits). 3. Contact account owner via out-of-band verified channel.
- **Recommended Response:** Revoke all refresh tokens & JTI entries in Redis, force password reset + MFA re-enrollment, suspend unauthorized API keys, and audit tenant activity during the session window.

---

### `UC-04` — API Abuse & BOLA Enumeration Detection
- **Detection Objective:** Detect automated object-ID guessing (BOLA/IDOR), unauthorized admin endpoint probing (BFLA), mass account creation, or SQL error-probing bursts.
- **Log Sources:** `CMP-04` API Gateway, `CMP-07` REST API (`EVT-05`, `EVT-07`), `CMP-08` PostgreSQL (`EVT-08`).
- **Detection Logic:** Trigger when a single `user_id` or `src_ip` generates **≥ 15 HTTP `401`/`403` denials (`EVT-07`)** across **≥ 5 distinct `target_id` values** within 5 minutes, **OR** ≥ 5 `EVT-08` syntax-class DB errors within 2 minutes.
- **Alert Severity:** **Medium–High (Wazuh Level 9)**
- **Illustrative Detection Pseudocode:**
```text
WINDOW 5m GROUP BY (actor.user_id, actor.src_ip):
  denied_count = COUNT(EVT-07 WHERE status_code IN [401, 403])
  distinct_ids = DISTINCT_COUNT(EVT-07.http.target_id)
  IF denied_count >= 15 AND distinct_ids >= 5:
    ALERT(severity="HIGH", use_case="UC-04", summary="Possible BOLA/IDOR Enumeration")

WINDOW 2m GROUP BY (actor.src_ip):
  IF COUNT(EVT-08 WHERE error_category == "sql_syntax") >= 5:
    ALERT(severity="HIGH", use_case="UC-04", summary="Possible SQL Injection Probing")
```
- **Analyst Investigation Steps:** 1. Inspect targeted routes and HTTP methods (`GET` ID sequence vs `PUT`/`DELETE` admin routes). 2. Verify whether **any** `200 OK` responses returned cross-tenant data (inspect `tenant_id` mismatch). 3. Correlate `correlation_id` against DB/WAF logs.
- **Recommended Response:** Block/throttle offending IP or revoke API key, check for vulnerable BOLA/SQLi path immediately, open P1 engineering ticket if any unauthorized `200 OK` occurred, and verify Postgres RLS coverage.

---

### `UC-05` — Possible Data Exfiltration Detection
- **Detection Objective:** Detect abnormal bulk data downloads, cross-tenant exports, or unauthorized large outbound network transfers.
- **Log Sources:** `CMP-07` REST API / `CMP-10` Storage (`EVT-11`), VPC Flow Logs & Egress Firewall (`EVT-10`).
- **Detection Logic:** Trigger when **Pattern A:** `EVT-11` exceeds 5× user's 30-day rolling baseline (or > 500 MB / > 10,000 rows exported in 15 min); **OR Pattern B:** `EVT-10` records denied/unusual outbound egress to non-allowlisted external IP with `bytes_out > 100 MB` in 10 min (or egress to cloud metadata `169.254.169.254`).
- **Alert Severity:** **Critical (Wazuh Level 13)**
- **Illustrative Detection Pseudocode:**
```text
ON event == EVT-11:
  IF bytes_transferred > 500MB OR record_count > 10000 OR bytes_transferred > (5 * baseline_30d):
    ALERT(severity="CRITICAL", use_case="UC-05", mitre="T1567")

ON event == EVT-10:
  IF dst_ip NOT IN egress_allowlist AND bytes_out > 100MB (10m window):
    ALERT(severity="CRITICAL", use_case="UC-05", mitre="T1041")
```
- **Analyst Investigation Steps:** 1. Confirm whether export matches scheduled customer/admin backup task. 2. Check destination IP/ASN/geo and TLS SNI/domain. 3. Pivot to `EVT-01`, `EVT-06`, and `EVT-07` to identify compromised account or SSRF/RCE host.
- **Recommended Response:** Immediately suspend involved user/workload token, isolate offending container/VM if host-originated, capture forensic memory/disk snapshot, initiate legal/privacy notification review if customer PII left the perimeter.

---

### `UC-06` — Suspicious File Upload Detection *(Bonus)*
- **Detection Objective:** Detect malware uploads, MIME/extension spoofing (e.g., `.pdf.exe` or HTML/SVG containing script tags), or repeated blocked uploads.
- **Log Sources:** `WORKER` Upload & AV Scanner (`EVT-09`).
- **Detection Logic:** Alert on **any** `EVT-09` where `av_verdict == "infected"`, OR `declared_mime != magic_mime`, OR double-extension pattern detected (`\.([a-z0-9]+)\.(exe|sh|js|php|svg|html)$`).
- **Alert Severity:** **High (Wazuh Level 10)**
- **Analyst Investigation Steps:** 1. Verify file stayed in quarantine and never moved to public Object Storage. 2. Look up `sha256` against VirusTotal/TI feed (do not upload confidential customer files). 3. Review user's recent uploads and login history.
- **Recommended Response:** Confirm quarantine purge, notify user/tenant if benign false positive vs. block account if malicious, verify `Content-Disposition: attachment` and AV signature freshness.
