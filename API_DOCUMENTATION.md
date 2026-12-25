# API Documentation

Base URL (default): `http://127.0.0.1:4174`

## Health & Engine
- `GET /api/health` — Service status, version, REA source, Copilot mode
- `GET /api/engine/status?refresh=1` — Live REA `binary_session` diagnostics, tool totals, providers
- `GET /api/overview` — Dashboard KPIs, severity/artifact distributions, recent jobs & projects
- `GET /api/events` — Server-Sent Events stream (`connected`, `job`, `evidence`, `finding`, `unknown`)
- `GET /api/migrations` — Applied database schema migrations

## Authentication & Multi-User Controls
- `POST /api/auth/register` — `{ email, password, displayName, organization? }` (first user = `admin`)
- `POST /api/auth/login` — `{ email, password }` → `{ user, token }`
- `POST /api/auth/logout` — Revokes bearer token
- `GET /api/auth/me` / `PUT /api/auth/me` — Session identity & profile update
- `GET /api/user/settings` / `PUT /api/user/settings` — `{ retentionDays, defaultReportFormat, autoDeleteUploads }`
- `DELETE /api/user/data?deleteAccount=0|1` — Self-service deletion of user data (and optionally account)
- `GET /api/audit-logs` — Personal audit trail (`admin` sees all)
- `GET /api/admin/users` (`admin`) · `PATCH /api/admin/users/:id/role` (`admin`)
- `POST /api/maintenance/cleanup` (`admin`) — Purge expired uploaded artifacts

## Investigations, Notes & Scans
- `GET /api/projects` · `GET /api/projects/:id` · `PATCH /api/projects/:id` · `DELETE /api/projects/:id`
- `POST /api/scans/upload` (multipart) · `POST /api/scans/local` (`{ path, authorized: true }`)
- `POST /api/projects/:id/jobs` — Re-run a specific REA tool on an artifact
- `GET /api/projects/:id/notes` · `POST /api/projects/:id/notes` · `DELETE /api/notes/:noteId`
- `GET /api/evidence/:evidenceId` — Summary + full raw Evidence JSON
- `PATCH /api/unknowns/:id` — Update status (`open` | `resolved` | `accepted`)
- `POST /api/projects/:id/copilot` — `{ question }` grounded in project Evidence
- `GET /api/history` — Chronological job history

## Core APK & Static Analysis
- `POST /api/apk/analyze` (multipart `.apk`/`.aab`/`.zip`) · `POST /api/apk/analyze-local`
- `GET /api/apk/analyses` · `GET /api/apk/analyses/:id`
- `GET /api/static/analyses` · `GET /api/static/analyses/:id`
- `POST /api/static/analyze-apk/:apkId` — Run/re-run DEX & advanced static analysis

## Binary Intelligence
- `POST /api/binary/analyze` (multipart) · `POST /api/binary/analyze-local`
- `GET /api/binary/analyses` · `GET /api/binary/analyses/:id`
- `GET /api/binary/:id/hex?offset=<n>&length=<n>` — Bounded random-access Hex/ASCII slice
- `POST /api/binary/compare` — `{ leftId, rightId }`

## Intelligence, Security & Comparison
- `GET /api/intelligence/strings?q=&regex=0|1&category=&source=&limit=`
- `GET /api/intelligence/permissions`
- `GET /api/intelligence/libraries`
- `GET /api/visual/intelligence` — All 10 visual forensics datasets
- `GET /api/security/assessment` · `GET /api/security/assessment/:projectId`
- `POST /api/software-compare/upload` (multipart `left` & `right`)
- `POST /api/software-compare/existing` (`{ kind, leftId, rightId }`)
- `GET /api/software-compare` · `GET /api/software-compare/:id`
- `GET /api/software-compare/:id/report?format=markdown|json`

## Reports & Saved Reports
- `GET /api/reports/generate?type=<executive|apk|static|security|binary|libraries|comparison|technical>&format=<json|csv|html|pdf>&projectId=&comparisonId=`
- `GET /api/saved-reports` · `POST /api/saved-reports` · `GET /api/saved-reports/:id` · `DELETE /api/saved-reports/:id`
