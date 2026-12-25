# Architecture

## High-Level System Design

```text
React + Vite + Tailwind v4 + Cytoscape.js + Recharts  (apps/web)
                          │
                    REST + SSE (/api/*)
                          │
Fastify 5 + TypeScript API Server                     (apps/api)
  ├── Security Middleware (Rate Limit, Auth, RBAC, Path Guards, Audit Logs)
  ├── Core Offline Engines (Zero Target Execution)
  │     ├── apk/       (ZIP, AXML, ARSC, Manifest, NSC, X.509/REA Certs)
  │     ├── static/    (DEX parser, API/Crypto/WebView, Credential/URL scanners)
  │     ├── binary/    (ELF32/64, PE32/PE32+, Mach-O 32/64/FAT, Hex window)
  │     ├── intel/     (15-category String Intel + Visual Forensics graph builder)
  │     ├── security/  (14-rule transparent assessment + weighted risk score)
  │     ├── compare/   (16-dimension APK & binary differential engine)
  │     └── reports/   (PDF 1.4 writer, HTML, JSON, CSV reproducible builder)
  ├── REA MCP Adapter  (stdio JSON-RPC 2.0 → unmodified rea-agents@7.2.0)
  ├── Evidence Copilot (Gemini / OpenAI-compat / Deterministic summary)
  └── Persistence      (Node.js built-in node:sqlite + JSON Evidence store)
```

## Storage & Migrations

- Local database: `data/project-xray.sqlite` (WAL mode, foreign keys ON).
- Versioned schema migrations managed by `apps/api/src/migrations.ts` (`schema_migrations` table):
  - `v1`: `initial_multiuser_owner_columns`
  - `v2`: `investigation_notes_and_saved_reports`
  - `v3`: `user_settings_and_audit_logs`
- Full raw Evidence JSON payloads live under `data/evidence/<evidence_id>.json`.
- Uploaded artifacts live under `data/artifacts/` and are automatically purged after `UPLOAD_RETENTION_HOURS` (default `24h`).
- Production PostgreSQL schema is provided at `db/postgres.schema.sql`.
