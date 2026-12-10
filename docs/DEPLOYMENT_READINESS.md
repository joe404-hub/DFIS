# DFIS Production Deployment Checklist & Readiness Guide

## 1. Overview & Architecture

DFIS (Digital Forensics Investigation Platform) is engineered for mission-critical, evidence-grade digital forensic investigations. This guide outlines production configuration requirements, security controls, transport hardening, and operational procedures to ensure evidentiary fidelity, data isolation, and deployment stability.

---

## 2. Production Environment Variable Reference

| Variable | Recommended Value | Description |
| :--- | :--- | :--- |
| `DFIS_ENV` | `production` | **Required**. Activates production security enforcement (fails closed on unconfigured CORS, enables HSTS over HTTPS, disables legacy dev tokens). |
| `DFIS_ADMIN_PASSWORD` | Strong password (≥12 chars) | Bootstrap password for initial `admin` account creation upon first startup. |
| `DFIS_ADMIN_EMAIL` | `admin@agency.gov` / `admin@dfis.local` | Email address associated with the primary administrator account. |
| `DFIS_ALLOW_DEV_TOKENS` | `false` | Strictly disables static development API keys in production. |
| `DFIS_ALLOWED_ORIGINS` | `https://forensics.agency.gov` | Comma-separated list of trusted web origins permitted for CORS preflight and requests. |
| `DFIS_TRUSTED_PROXIES` | `127.0.0.1,10.0.0.1` | Comma-separated IP addresses of trusted reverse proxies terminating TLS/HTTPS. |
| `DFIS_MAX_UPLOAD_BYTES` | `524288000` (500 MiB) | Maximum allowed evidence container upload size (bytes). |
| `DFIS_BUSY_TIMEOUT_MS` | `10000` (10 seconds) | SQLite busy timeout lock retry duration in milliseconds. |
| `DFIS_CSP_POLICY` | (Optional override) | Custom Content Security Policy directives; defaults to strict `default-src 'self'`. |
| `OLLAMA_HOST` | `http://localhost:11434` | Endpoint for local, air-gapped forensic LLM (llama3.2:3b). |
| `DFIS_LLM_MODEL` | `llama3.2:3b` | Target local model for grounded forensic chat and concept explanation. |

---

## 3. Deployment Configuration Checklist

### 3.1 Admin Account Bootstrap & Provisioning
- [ ] Ensure `DFIS_ADMIN_PASSWORD` is configured in production environment secrets with at least 12 characters, including uppercase, lowercase, numbers, and symbols.
- [ ] Alternatively, provision practitioners via the secure CLI tool:
  ```bash
  python -m app.services.auth_provision --username lead_examiner --role examiner --email examiner@agency.gov --password "..."
  ```
- [ ] Verify default demo accounts are disabled in production (`DFIS_ALLOW_DEMO_ACCOUNTS=false`).

### 3.2 CORS & Origin Isolation
- [ ] Set `DFIS_ALLOWED_ORIGINS` to the exact frontend domain(s) (e.g. `https://dfis.agency.gov`).
- [ ] Confirm wildcard (`*`) origins are NOT used. Unrecognized origins fail closed automatically.

### 3.3 HTTP Security Headers & CSP
- [ ] Verify standard browser hardening headers are emitted on all HTTP responses:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
- [ ] Ensure Content Security Policy (CSP) restricts script execution to `'self'` and blocks `'unsafe-eval'`.

### 3.4 Reverse Proxy, TLS & HSTS
- [ ] Terminate TLS/HTTPS at the reverse proxy (Nginx, Traefik, AWS ALB, Caddy).
- [ ] Pass `X-Forwarded-Proto: https` and `X-Forwarded-For: <client_ip>` from trusted proxy IPs.
- [ ] Set `DFIS_TRUSTED_PROXIES` to the proxy IP addresses so `Strict-Transport-Security: max-age=31536000; includeSubDomains` is emitted securely.

### 3.5 Evidence Storage & Filesystem Hardening
- [ ] Mount `/home/user/DFIS/backend/data` (or configured `DATA_DIR`) on encrypted, redundant persistent storage.
- [ ] Verify directory permissions are set to POSIX `0700` (`rwx------`) and evidence files to `0600` (`rw-------`).
- [ ] Ensure symbolic links are strictly prohibited inside the evidence directories.
- [ ] Confirm evidence upload paths use atomic exclusive file creation (`O_CREAT | O_EXCL`) to eliminate TOCTOU race conditions.

### 3.6 SQLite Concurrency & Durability
- [ ] SQLite is automatically initialized with:
  - `PRAGMA journal_mode=WAL;` (Write-Ahead Logging for non-blocking concurrent reads).
  - `PRAGMA synchronous=NORMAL;` (Crash-resilient forensic durability).
  - `PRAGMA foreign_keys=ON;` (Per-connection referential integrity enforcement).
  - `PRAGMA busy_timeout=10000;` (Bounded retry wait queue).
- [ ] Establish regular online backup routines using SQLite's online backup API or `.backup` command:
  ```bash
  sqlite3 backend/data/dfis.db ".backup 'backend/data/backups/dfis_$(date +%Y%m%d_%H%M%S).db'"
  ```

### 3.7 Quota Enforcement & Denial of Service Protection
- [ ] Ensure `DFIS_MAX_UPLOAD_BYTES` is set appropriately for your agency's network capacity.
- [ ] Verify ZIP archive extraction limits (250 MB single-file, 1 GB case quota, maximum 1,000 files per archive) to guard against decompression bombs.

---

## 4. Startup Verification & Health Checks

Run the following smoke check commands after starting the services:

1. **API Health & Version Check**:
   ```bash
   curl -I http://localhost:8000/api/llm/status -H "Authorization: Bearer <ADMIN_OR_EXAMINER_TOKEN>"
   ```
2. **Current Session / User Profile**:
   ```bash
   curl -s http://localhost:8000/api/auth/me -H "Authorization: Bearer <TOKEN>"
   ```
3. **Database Integrity Check**:
   ```bash
   sqlite3 backend/data/dfis.db "PRAGMA integrity_check;"
   ```
   *Expected output: `ok`*

---

## 5. Summary of Forensic Evidentiary Guarantees

- **Cryptographic Hash Immutability**: All evidence files receive immediate SHA-256 calculation at time of ingestion. Hash verification endpoints validate on-disk bytes against stored records.
- **Custody Chain Lineage**: Every case creation, evidence acquisition, parser ingestion, rule detection, and recommendation status change logs an immutable `CustodyEvent` with actor, action, timestamp, and details.
- **4-Tier Evidentiary States**: Investigation analysis separates findings into canonical states:
  1. `OBSERVED`: Grounded in extracted artifacts with explicit evidence IDs.
  2. `SUPPORTED HYPOTHESIS`: Corroborated attack chain hypothesis.
  3. `NOT ESTABLISHED`: Evaluated hypothesis without sufficient artifact support.
  4. `INSUFFICIENT EVIDENCE`: Evidence gaps identified for examiner verification.
