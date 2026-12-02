# zero-trust-cloud-security — Zero-Trust API Gateway & Cloud Security Posture Auditor

A zero-dependency Python implementation of **Zero-Trust API security protocols** and a **Cloud Security Posture & IAM Policy Auditor** built with Python's `asyncio`, `ssl`, `hmac`, and `hashlib` standard libraries.

---

## Architecture

```text
                           ┌──────────────────────────────────────────────────┐
  Signed HTTPS Request ───▶│            ZeroTrustGateway (asyncio)            │
  (Bearer JWT + HMAC)      │  1. TLS 1.2/1.3 Transport Context (mTLS-ready)   │
                           │  2. HMAC-SHA256 Signature + Nonce Replay Guard   │
                           │  3. Stateless HS256 JWT + RBAC Scope Enforcement │
                           │  4. OWASP Security Response Headers              │
                           └────────────────────────┬─────────────────────────┘
                                                    │
                                                    ▼
                           ┌──────────────────────────────────────────────────┐
                           │             CloudSecurityAuditor                 │
                           │  • AWS/Cloud IAM Least-Privilege Policy Checks   │
                           │  • Security Group 0.0.0.0/0 Sensitive Port Scan  │
                           │  • Storage Bucket Public Access & Encryption     │
                           │  • TLS Minimum Version & Secret Leak Detection   │
                           └──────────────────────────────────────────────────┘
```

---

## Applied Security Protocols & Controls

1. **Stateless JWT (HS256) & RBAC (`src/cloudsec/auth.py`)**:
   - Signs and verifies JSON Web Tokens using constant-time `hmac.compare_digest`
   - Defends against algorithm confusion attacks (rejects `alg=none` or unexpected algorithms), issuer mismatch, and expired tokens
   - Enforces least-privilege **Role-Based Access Control (RBAC)** scopes (`viewer`, `editor`, `admin`) returning `403 Forbidden` on privilege escalation attempts

2. **HMAC-SHA256 Request Signing & Replay Protection (`src/cloudsec/hmac_signer.py`)**:
   - Signs canonical request digests (`METHOD + PATH + TIMESTAMP + NONCE + SHA256(BODY)`)
   - Enforces a 30-second timestamp skew window and an in-memory nonce cache to block **replay attacks** (`401 Unauthorized`)

3. **OWASP HTTP Security Hardening (`src/cloudsec/gateway.py`)**:
   - Injects `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `Referrer-Policy`, and `Cache-Control: no-store` on every response
   - Supports TLS/HTTPS via `ssl.SSLContext`

4. **Cloud Security Posture & IAM Policy Auditor (`src/cloudsec/auditor.py`)**:
   - **IAM-001 / IAM-002 / IAM-003**: Flags wildcard `*:*` admin policies and public `Principal: "*"` grants
   - **NET-001**: Flags sensitive ports (`22, 3389, 3306, 5432, 6379, 27017`) exposed to `0.0.0.0/0`
   - **STR-001 / STR-002**: Flags public cloud storage buckets and missing encryption at rest
   - **TLS-001**: Flags endpoints allowing deprecated TLS (`< 1.2`)
   - **SEC-001 / SEC-002 / SEC-003**: Detects hardcoded AWS Access Keys (`AKIA...`), private keys, and secret tokens

---

## Verified Test & Audit Results

### Automated Security Test Suite (`python3 -m unittest discover -s tests -v`)
All security tests pass against a live `ZeroTrustGateway` instance (`0.020s`):
- `test_jwt_tampering_and_expiration_rejected` — verifies signature tampering and expired JWT rejection
- `test_gateway_rbac_hmac_replay_and_owasp_headers` — verifies valid signed requests, OWASP headers, **nonce replay blocking (401)**, **tampered HMAC rejection (401)**, **RBAC privilege escalation blocking (403)**, and **admin cloud audit API (200)**
- `test_secret_scanner_detects_hardcoded_credentials` — verifies AWS key and secret token detection

### Sample Cloud Posture Audit Output (`python3 demo/run_audit_demo.py`)
Auditing a misconfigured cloud IAM policy + VPC/storage config flags **6 findings (3 CRITICAL, 2 HIGH, 1 MEDIUM)**:
- `IAM-001` (`CRITICAL`): Wildcard admin privileges (`Action='*'` on `Resource='*'`)
- `IAM-003` (`CRITICAL`): Public principal (`'*'`) allowed in resource policy
- `NET-001` (`CRITICAL`): PostgreSQL port `5432` exposed to `0.0.0.0/0`
- `STR-001` (`HIGH`): Cloud storage bucket allows public access
- `STR-002` (`MEDIUM`): Server-side encryption at rest is disabled
- `TLS-001` (`HIGH`): Weak minimum TLS version (`1.0`)

---

## Quick Start

```bash
# Run automated security test suite
python3 -m unittest discover -s tests -v

# Run cloud security posture audit demo
python3 demo/run_audit_demo.py
```

---

## Project Structure

```text
zero-trust-cloud-security/
├── README.md
├── pyproject.toml
├── src/cloudsec/
│   ├── __init__.py
│   ├── auth.py          # HS256 JWT authentication & RBAC scope enforcement
│   ├── hmac_signer.py   # HMAC-SHA256 request signing & anti-replay nonce guard
│   ├── auditor.py       # Cloud IAM, network, storage, TLS & secret scanner
│   └── gateway.py       # Async Zero-Trust HTTP/TLS API security gateway
├── demo/
│   └── run_audit_demo.py
└── tests/
    └── test_security.py
```
