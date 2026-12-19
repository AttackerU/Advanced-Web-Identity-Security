# Cryptography & Public Key Infrastructure (PKI) Design

> **Document ID:** `SC-CRYPTO-001` | **Version:** `1.0` | **Standards:** NIST SP 800-57, FIPS 140-3, RFC 8446 (TLS 1.3), OWASP Password Storage Cheat Sheet  
> **Related:** [application-architecture.md](../Architecture/application-architecture.md) | [identity-access-management.md](../IAM-RBAC-MFA/identity-access-management.md)

---

## 1. Cryptographic Design Principles

1. **Zero Hardcoded Secrets:** Never store plaintext passwords, private keys, API tokens, or encryption keys in source code, Git history, container images, or environment files committed to repositories.
2. **Defense-in-Depth Encryption:** Protect sensitive data **in transit** (TLS 1.3 / mTLS), **at rest** (AES-256 envelope encryption), and **in application state** (Argon2id hashing, field-level encryption for TOTP seeds).
3. **Standardized, Vetted Algorithms Only:** Never roll custom cryptography. Deprecate MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA-1024, and TLS 1.0/1.1.
4. **Automated Key Lifecycle Management:** Hardware-backed KMS/HSM root keys, strict separation of duties, least-privilege IAM key policies, and scheduled rotation.

---

## 2. Core Cryptographic Building Blocks

| Mechanism | Recommended Standard / Algorithm | SecureCloud Use Case | Key Security Rationale |
| --- | --- | --- | --- |
| **Symmetric Encryption** | **AES-256-GCM** (Authenticated Encryption with Associated Data) | Database/volume encryption at rest, object storage (SSE-KMS), TOTP seed encryption, backups | Fast bulk encryption with built-in integrity/authentication tag; prevents bit-flipping tampering |
| **Asymmetric Encryption & Signatures** | **RSA-3072 / ECDSA (P-256 / Ed25519)**; **ECDHE** for key exchange | TLS handshakes, mTLS workload identity, JWT signing (`RS256` / `ES256`), code/container signing | Separates public verification key from KMS-protected private signing key; enables non-repudiation |
| **Cryptographic Hashing** | **SHA-256 / SHA-384** | File integrity digests, PKCE `S256` challenge, webhook HMAC-SHA256, log integrity chains | Collision-resistant one-way digest (never use alone for password storage) |
| **Password Hashing** | **Argon2id** (preferred: `m=65536 KiB`, `t=3`, `p=4`) or **bcrypt** (`cost >= 12` fallback) | User credential storage (`CMP-08` isolated auth schema) | Memory-hard resistance against GPU/ASIC brute-force cracking |
| **Cryptographic Salts** | **128-bit (16-byte) CSPRNG** unique per password | Paired automatically inside every Argon2id/bcrypt hash string | Defeats rainbow tables and hides identical passwords across accounts |
| **Digital Signatures** | **ES256 / Ed25519 / RS256** (and **HMAC-SHA256** for shared-secret webhooks) | Signed JWT access tokens, container image signatures (Cosign), payment webhook verification | Guarantees authenticity and integrity; detects any tampering in transit |

---

## 3. Transport Layer Security (TLS 1.2 & TLS 1.3)

| Attribute | TLS 1.2 (Fallback Compatibility) | TLS 1.3 (Preferred Standard) |
| --- | --- | --- |
| **Allowed Ciphers** | `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, `CHACHA20_POLY1305` | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` |
| **Perfect Forward Secrecy (PFS)** | Enforced via `ECDHE` (static RSA disabled) | Mandatory by protocol design |
| **Handshake Latency** | 2-RTT | 1-RTT (0-RTT disabled for state-changing APIs to prevent replay) |
| **Legacy Protocols** | SSLv3, TLS 1.0, TLS 1.1 **disabled** | N/A |
| **HSTS Policy** | `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` | Same |

- **External Traffic (`TB-01`):** Public edge terminates TLS 1.3 (TLS 1.2 fallback for legacy enterprise clients) with automated certificate renewal via ACME/managed CA.
- **Internal Service-to-Service Traffic (`TB-02`, `TB-03`, `TB-04`, `TB-06`):** Enforces **Mutual TLS (mTLS)** via a service mesh or internal PKI so both client and server cryptographically authenticate each other using short-lived workload certificates (24-hour TTL).

---

## 4. Public Key Infrastructure (PKI) & Digital Certificates

### 4.1 PKI Hierarchy for SecureCloud

```mermaid
flowchart TB
    ROOT["Offline Root Certificate Authority (CA)<br/>Air-gapped HSM · ECDSA P-384 · 10-Year Validity"]
    INT_EXT["Public CA (Trusted External)<br/>DV/OV TLS Certs · ACME Auto-Renewal"]
    INT_INT["Internal Issuing CA (Private PKI)<br/>Cloud Private CA / Vault PKI · 2–3 Year Validity"]

    EDGE["Edge / WAF TLS Certs<br/>(*.securecloud.example · 90-Day TTL)"]
    MESH["Service Mesh / mTLS Workload Certs<br/>(SPIFFE IDs · 24-Hour Auto-Rotated)"]
    DBTLS["Database & SIEM Node Certs<br/>(PostgreSQL · Redis · Wazuh · 30–90 Day TTL)"]
    SIGN["JWT & Artifact Signing Keys<br/>(KMS / HSM · 90-Day Rotation)"]

    ROOT -->|"Cross/Subordinate Sign"| INT_INT
    INT_EXT --> EDGE
    INT_INT --> MESH
    INT_INT --> DBTLS
    INT_INT --> SIGN
```

### 4.2 Digital Certificate Lifecycle Controls

| Stage | Control Specification |
| --- | --- |
| **Issuance** | Automated CSR generation with minimum RSA-2048/3072 or ECDSA P-256 keys; SAN entries explicitly scoped (avoid wildcards where feasible). |
| **Certificate Authority (CA)** | Publicly trusted CA for external HTTPS (`CMP-02`); private internal CA (e.g., HashiCorp Vault PKI / Cloud Private CA) with offline root for mTLS. |
| **Validation & Revocation** | OCSP Stapling at the edge; short-lived internal certificates (24h–30d) minimize CRL/OCSP dependency; emergency revocation runbook on key compromise. |
| **Monitoring & Renewal** | Automated renewal at 33% remaining validity; Wazuh/monitoring alerts trigger at 30, 14, and 7 days prior to any expiry. |

---

## 5. Password Hashing & Salt Architecture

```text
User Password Input (HTTPS TLS 1.3)
        │
        ▼
[Pre-check: Length ≥ 12 chars · Breached-password k-anonymity API]
        │
        ▼
[CSPRNG generates unique 16-byte random salt]
        │
        ▼
[Argon2id (m=65536 KiB, t=3 iterations, p=4 threads, hashLen=32 bytes)]
        │
        ▼
Stored in Isolated Auth Schema (PostgreSQL):
$argon2id$v=19$m=65536,t=3,p=4$<base64-salt>$<base64-hash>
        │
        └── (Verification uses constant-time comparison to defeat timing side-channels)
```

> **Note:** Optional **pepper** (a separate HMAC key stored inside KMS/Secrets Manager, *not* the database) can be applied prior to Argon2id hashing to provide additional protection even if the entire database table is leaked.

---

## 6. Envelope Encryption & Key Management Architecture

SecureCloud uses **Envelope Encryption** via Cloud KMS / HSM so master keys (**KEKs — Key Encryption Keys**) never leave hardware security modules:

1. **Encryption at Rest (PostgreSQL, Redis Snapshots, Backups, Wazuh Indexer):**
   - Each storage volume or tenant dataset is encrypted with a unique **Data Encryption Key (DEK)** using `AES-256-GCM`.
   - The DEK is encrypted ("wrapped") by a hardware-backed **KEK** inside KMS and stored alongside the ciphertext.
   - Cloud Object Storage (`CMP-10`) enforces **SSE-KMS** with per-tenant encryption context (`tenant_id`) to prevent cross-tenant decryption confusion.
2. **Application-Layer Field Encryption:**
   - Extra-sensitive secrets (e.g., user TOTP MFA seeds, customer webhook HMAC secrets) are envelope-encrypted by the application before database insertion.
3. **Key Management & Rotation Policy:**

| Key Type | Storage Location | Rotation Schedule | Access Control |
| --- | --- | --- | --- |
| **Root / Master KEK** | FIPS 140-3 Level 3 HSM / Cloud KMS | Annual (automated versioning) | `ROL-02` Security Admin (dual control for export/delete) |
| **JWT Signing Key (`ES256`/`RS256`)** | Cloud KMS asymmetric signing key | Every **90 days** (JWKS overlap for active TTL) | AuthN Service IAM role (`kms:Sign` only) |
| **Database / Storage DEKs** | KMS-wrapped alongside encrypted object/volume | Annual or on incident | Service workload IAM role (scoped context) |
| **TLS Edge Certificates** | Managed ACM / Vault PKI | Every **60–90 days** (auto-renew) | Edge load balancer / WAF only |
| **Internal mTLS Workload Certs** | Service Mesh CA (in-memory only) | Every **24 hours** | Ephemeral pod identity (SPIFFE) |
| **Third-Party API & DB Secrets** | Cloud Secrets Manager | Every **30–90 days** (dynamic DB leases preferred) | Exact consuming microservice role |

---

## 7. Secret Hygiene & Practical Recommendations

- **Never commit `.env`, `.pem`, `.key`, `.pfx`, or credential JSON files** to Git; enforce `.gitignore` + pre-commit (`gitleaks`) + CI secret scanning.
- **Separate Keys by Environment:** Development, staging, and production environments must never share KEKs, JWT signing keys, or database encryption keys.
- **Crypto-Agility:** Abstract cryptographic operations behind a single internal library/interface so parameters (e.g., Argon2id memory cost or transition to post-quantum hybrid TLS `X25519MLKEM768`) can be upgraded without rewriting business services.
- **Secure Memory & Logging:** Zeroize sensitive buffers where supported and mask authorization headers, cookies, reset tokens, and private keys before emitting logs to Wazuh.
