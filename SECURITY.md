# Security Model & Responsible Use

## Core Guarantees

- **No Target Execution:** Uploaded APKs, binaries, scripts, and archives are **never installed, loaded, or executed**.
- **No Outbound Probing:** Extracted URLs, domains, and IP addresses are **never contacted automatically**.
- **Untrusted Input Isolation:**
  - All ZIP/APK extraction runs strictly in memory with entry count (`25,000`), single-entry size (`32 MiB`), total declared size (`1.5 GiB`), compression-ratio (`150x`), and Zip-Slip path sanitization defenses.
  - Binary parsers use bounds-checked random-access reads (`openSync` / `readSync`).
  - AI Copilot wraps all target-derived strings inside `<untrusted_target_evidence>` delimiters and forbids executing target instructions.
  - Raster app icons are validated by magic bytes (PNG/JPEG/WebP only — SVGs rejected).

## Application Security Controls

- **Password Hashing:** `crypto.scryptSync` with random 16-byte per-user salt and `crypto.timingSafeEqual` verification.
- **Sessions:** 32-byte CSPRNG bearer tokens stored in SQLite with 7-day expiry and immediate logout revocation.
- **RBAC & Ownership Isolation:** First registered user receives `admin`; subsequent users receive `analyst` (`viewer` supported via admin role updates). Owned investigations enforce owner-or-admin checks (`403 Forbidden` otherwise).
- **Rate Limiting:** Sliding-window per-IP limiter (`180 req/min` global API, `15 req/min` on auth endpoints).
- **Path Traversal Prevention:** `isSafeAbsoluteInputPath` blocks relative paths, `..` segments, NUL bytes, and raw device prefixes across **all** local-path endpoints.
- **Upload Retention:** Automatic hourly cleanup removes uploaded artifacts older than `UPLOAD_RETENTION_HOURS` (default `24h`).
- **Audit Logging:** Records registration, logins, failures, logouts, creations, renames, deletions, notes, saved reports, settings changes, role changes, and denied access attempts.
- **Secrets Management:** API keys and configuration live exclusively in environment variables (never committed).

## Limitations & Production Checklist

- Intended for local/private network deployment by default (`HOST=127.0.0.1`).
- Before exposing publicly: terminate TLS behind a reverse proxy, migrate SQLite to PostgreSQL (`db/postgres.schema.sql`), restrict CORS origins, and enable container sandboxing for untrusted uploads.
- Only analyze software you own or are explicitly authorized to inspect.
