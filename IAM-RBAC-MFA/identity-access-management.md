# Identity & Access Management (IAM), RBAC & MFA Design

> **Document ID:** `SC-IAM-001` | **Version:** `1.0` | **Standards:** NIST SP 800-63B, NIST RBAC, OAuth 2.0 / OIDC (PKCE)  
> **Related:** [application-architecture.md](../Architecture/application-architecture.md) | [zero-trust-security-design.md](../Zero-Trust/zero-trust-security-design.md) | [security-events.md](../SOC-SIEM/security-events.md)

---

## 1. IAM Core Principles

1. **Least Privilege:** Every human user, administrator, and machine workload receives only the minimum permissions required to perform its job function.
2. **Role-Based Access Control (RBAC) + Tenant Scoping (ABAC):** Permissions are assigned to roles, not individuals, and evaluated alongside contextual attributes (`tenant_id`, device posture, IP risk, MFA status).
3. **Separation of Duties (SoD):** Security Auditors cannot modify configs; Developers cannot access production customer data or self-approve deployments; Super Admin actions require dual control or break-glass logging.
4. **Phishing-Resistant Authentication:** Mandatory MFA across all accounts, with FIDO2/WebAuthn hardware keys enforced for privileged roles.

---

## 2. Role Definitions

| Role ID | Role Name | Scope & Purpose | MFA Requirement | Session TTL |
| --- | --- | --- | --- | --- |
| `ROL-01` | **Super Administrator** | Break-glass platform root, emergency recovery, billing/org ownership, policy approval | **Mandatory FIDO2 / WebAuthn** (hardware key) | 15 min access / 1 hr max privileged elevation (JIT) |
| `ROL-02` | **Security Administrator** | Manages IAM/MFA policies, KMS keys, WAF rules, Wazuh SIEM rules, incident response | **Mandatory FIDO2 / WebAuthn** | 15 min access / 4 hr session |
| `ROL-03` | **Application Administrator** | Manages tenant workspaces, user provisioning, app feature flags, support settings | **Mandatory WebAuthn or TOTP** | 15 min access / 4 hr session |
| `ROL-04` | **Developer** | Builds/deploys via CI/CD, accesses dev/staging environments, reads sanitized app metrics | **Mandatory WebAuthn or TOTP** | 15 min access / 8 hr session |
| `ROL-05` | **Standard User** | Day-to-day SaaS customer user managing own projects, documents, and profile | **Mandatory TOTP / WebAuthn** (risk-based step-up) | 15 min access / 8 hr sliding refresh |
| `ROL-06` | **Read-Only Auditor** | Compliance, internal audit, and SOC verification; read-only access to logs and configs | **Mandatory WebAuthn or TOTP** | 15 min access / 4 hr session |

---

## 3. Role-Permission Matrix

**Legend:** `F` = Full Control · `C/R/U` = Create/Read/Update · `R` = Read-Only · `R*` = Own/Tenant-Scoped Only · `D` = Denied · `JIT` = Just-in-Time Approved Elevation Only

| Resource / Action | `ROL-01` Super Admin | `ROL-02` Security Admin | `ROL-03` App Admin | `ROL-04` Developer | `ROL-05` Standard User | `ROL-06` Read-Only Auditor |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Platform Root & Org Settings** | `JIT / F` | `R` | `R` | `D` | `D` | `R` |
| **IAM Roles & MFA Policies** | `JIT / Approve` | `F` | `R` | `D` | `D` | `R` |
| **KMS Keys & Secrets Manager** | `Approve Only` | `Manage Policy` | `D` | `Dev/Stg Only` | `D` | `R (Metadata)` |
| **Wazuh SIEM Rules & Alerts** | `R` | `F` | `D` | `D` | `D` | `R` |
| **Immutable Audit Logs (`TB-06`)** | `R` | `R` | `R*` (Tenant) | `D` | `D` | `R` |
| **Production App Config / Flags** | `JIT / R` | `R` | `C/R/U` | `PR Only` | `D` | `R` |
| **Dev / Staging Environments** | `R` | `R` | `R` | `C/R/U` | `D` | `R` |
| **CI/CD Deploy to Production** | `D` (SoD) | `Approve Gate` | `D` | `Submit PR` | `D` | `R` |
| **Tenant User Accounts** | `JIT / F` | `Suspend / Lock` | `C/R/U*` | `D` | `R/U` (Self) | `R` |
| **Customer Workspace Documents** | `D` (No Browse) | `D` | `Metadata Only` | `D` | `C/R/U*` | `D` |
| **Billing & Subscription Settings** | `F` | `R` | `R/U*` | `D` | `R` (Self) | `R` |
| **Break-Glass Emergency Access** | `Dual-Key + Alert` | `Monitor / Alert` | `D` | `D` | `D` | `Post-Review` |

> **Separation of Duties Highlight:** Notice that `ROL-01` (Super Admin) cannot unilaterally browse customer documents, alter SIEM logs, or push unreviewed code directly to production. Every `ROL-01` elevation requires **Just-in-Time (JIT)** approval and emits a high-priority SIEM alert.

---

## 4. Multi-Factor Authentication (MFA) Strategy

| Factor Tier | Mechanism | Assigned Roles | Phishing Resistance |
| --- | --- | --- | --- |
| **Tier 1 (Preferred)** | **FIDO2 / WebAuthn** (Hardware security keys, platform passkeys) | Mandatory for `ROL-01`, `ROL-02`; recommended for all | **High** (origin-bound cryptographic proof) |
| **Tier 2 (Standard)** | **TOTP Authenticator App** (RFC 6238, 6-digit, 30s window) | `ROL-03`, `ROL-04`, `ROL-05`, `ROL-06` | Medium (mitigated with step-up & anomaly alerts) |
| **Tier 3 (Recovery Only)** | Single-use hashed recovery codes (10 generated at enrollment) | Emergency fallback only; triggers `EVT-04`/security email | Single-use, stored as Argon2id hashes |
| **Deprecated / Disallowed** | SMS OTP / Email OTP as sole MFA for admins | Disabled for privileged roles (vulnerable to SIM-swap) | Low |

**Step-Up MFA Triggers:** Changing email/password, enrolling/removing MFA devices, exporting bulk tenant data, assigning elevated roles (`PUT /admin/users/{id}/role`), or signing in from a new device/country.

---

## 5. Password Policy (NIST SP 800-63B Aligned)

| Policy Rule | Standard User (`ROL-05`) | Privileged / Internal Roles (`ROL-01`–`ROL-04`, `ROL-06`) |
| --- | --- | --- |
| **Minimum Length** | **12 characters** (passphrases encouraged) | **14–16 characters** |
| **Maximum Length** | Up to 128 characters (no silent truncation) | Up to 128 characters |
| **Complexity Rules** | No arbitrary symbol/uppercase rules that encourage predictable patterns | Same (entropy via length + blocklist) |
| **Breached-Password Screening** | Checked against leaked credential lists (k-anonymity API) | Mandatory |
| **Storage Algorithm** | Argon2id (`m=65536, t=3, p=4`) + 16-byte random salt | Same |
| **Periodic Forced Expiry** | **No** arbitrary 90-day rotation (only on suspected compromise) | Only on compromise or offboarding |
| **Password Reuse** | Block last 5 password hashes | Block last 10 password hashes |

---

## 6. Account Lockout, Throttling & Recovery

| Mechanism | Threshold / Behavior | Defensive Purpose |
| --- | --- | --- |
| **Progressive Rate Throttling** | Delay/CAPTCHA after 3 fails; HTTP `429` after 5 fails in 2 min per IP+account | Slows automated credential stuffing without easy DoS |
| **Temporary Account Lockout** | 15-minute soft lock after 10 consecutive failures; notifies user via email | Blocks sustained targeted guessing |
| **SIEM Alert Trigger** | ≥5 failures in 2 min → `UC-01` High Alert (`EVT-03`) | Alerts SOC for active spraying/brute-force |
| **Self-Service Password Reset** | Single-use 256-bit CSPRNG token (SHA-256 hashed in DB), **15-min TTL**, generic `"If account exists..."` response | Prevents user enumeration & token hijack |
| **Post-Reset Actions** | Revoke **all** active refresh tokens/JTIs in Redis; email confirmation sent to user | Immediately kicks out attacker session |
| **MFA Reset Verification** | Requires identity verification + 24-hr cool-down notification (privileged roles require `ROL-02` dual approval) | Stops social-engineering MFA bypass |

---

## 7. Account Lifecycle Management (Joiner–Mover–Leaver)

```mermaid
flowchart LR
    J["JOINER<br/>HR/Org Approval →<br/>Least-Priv Role +<br/>Mandatory MFA Enroll"] --> A["ACTIVE<br/>SSO/OIDC · Step-Up MFA ·<br/>Quarterly Access Review"]
    A --> M["MOVER<br/>Remove Old Role First →<br/>Re-Approve New Role →<br/>Revoke Stale Sessions"]
    M --> A
    A --> L["LEAVER<br/>Immediate Disable (<15 min) →<br/>Revoke Tokens & API Keys →<br/>Archive Audit Trail (365d)"]
```

- **Quarterly Access Reviews:** `ROL-02` Security Admins and workspace owners attest to active role assignments every 90 days; unattested privileged accounts are automatically suspended.
- **Dormant Account Hygiene:** Accounts inactive for **90 days** receive warning notifications and are suspended at **120 days** (service accounts require annual owner recertification).

---

## 8. Privileged Access Management (PAM)

- **Zero Standing Super Admin Privileges:** `ROL-01` operates under a standard low-privilege account daily and requests **Just-in-Time (JIT)** elevation (ticket ID + justification + max 1-hour TTL) approved by a peer reviewer.
- **Dedicated Admin Workstations / IAP:** Administrative consoles (`Wazuh`, cloud IAM, `/admin`) are reachable **only** through an Identity-Aware Proxy requiring managed device posture + FIDO2 MFA.
- **Session Recording & Audit:** All privileged CLI/SSH/console sessions are brokered through a bastion/PAM gateway (no direct SSH on port 22 from the Internet) with full command audit logging to `TB-06`.

---

## 9. Secure Authentication Flow (OAuth 2.0 + OIDC + PKCE)

1. Client generates random `code_verifier` and SHA-256 `code_challenge` (`S256`).
2. User authenticates at the AuthN Service (`CMP-05`) over TLS 1.3 with password + mandatory MFA (`WebAuthn`/`TOTP`).
3. AuthN Service returns short-lived authorization `code` (60s TTL) bound to `code_challenge` and exact `redirect_uri`.
4. Backend/SPA exchanges `code` + `code_verifier` for:
   - **Access Token (JWT, `ES256`/`RS256`, 15 min TTL)** containing `sub`, `tenant_id`, `role`, `scope`, `jti`, `iss`, `aud`, `exp`.
   - **Refresh Token (opaque 256-bit random value)** stored in `HttpOnly; Secure; SameSite=Strict` cookie and hashed in Redis.
5. Refresh token rotation invalidates the old token on each refresh; **reuse of an old refresh token** revokes the entire session family and alerts Wazuh (`UC-03`).
