# PROJECT X-RAY — Testing Guide

This guide documents all automated unit/engine tests, live end-to-end integration tests, type checks, and manual verification steps.

## Test Commands

Run from `c:\Users\Gd\Desktop\project-xray`:

```bash
# Type-check both workspaces (API + Web)
npm run check

# Production build (Vite frontend + TypeScript API)
npm run build

# All 6 engine unit test suites
npm test

# Live End-to-End Integration Test (requires running server on http://127.0.0.1:4174)
node apps/api/scripts/test-e2e-integration.mjs
```

## Engine Unit Test Suites (`npm test`)

| Script | Coverage | Target Input |
| --- | --- | --- |
| `apps/api/scripts/test-apk-engine.mjs` | ZIP validation, zip-slip/invalid-magic rejection, AXML decoding, manifest components, exported flags, permissions, signing & findings | Synthetic valid & malformed APK buffers |
| `apps/api/scripts/test-static-engine.mjs` | DEX header/metadata, classes/methods/fields, confirmed vs. heuristic findings, placeholder credential suppression | Synthetic APK + DEX v039 |
| `apps/api/scripts/test-binary-engine.mjs` | ELF64, Mach-O 64, and real Windows PE32+ parsing, hex window inspection, metadata comparison | Synthetic ELF/Mach-O + read-only `node.exe` |
| `apps/api/scripts/test-string-intel.mjs` | 16 string categories, regex filtering, masking, offsets, relationship graph | Synthetic APK + evidence store |
| `apps/api/scripts/test-security-engine.mjs` | 14 transparent rules, risk score formula, confirmed/suspected/informational weighting | Synthetic risky APK (`CAMERA` = 0 pts, score = `37/100 Moderate`) |
| `apps/api/scripts/test-compare-engine.mjs` | 16-dimension APK & binary diff, added/removed/modified/unchanged, markdown report export | Two synthetic APK/binary versions |

## End-to-End Integration Test (`test-e2e-integration.mjs`)

Runs against a live server (`XRAY_BASE_URL`, defaulting to `http://127.0.0.1:4174`) using native Node `fetch` and verifies:

1. Health, database migrations (`v1`, `v2`, `v3`), overview KPIs, and REA engine status.
2. Multi-user registration (User A & User B), `/api/auth/me`, `/api/auth/login`.
3. Private file upload via multipart form, owner assignment, rename (`PATCH /api/projects/:id`), investigation notes (`POST/GET /api/projects/:id/notes`), saved report snapshot (`POST/GET /api/saved-reports`), and user settings (`PUT/GET /api/user/settings`).
4. **Authorization & RBAC isolation:**
   - User B receives `403` attempting to read, rename, delete, read notes, read report, query Copilot, or enqueue jobs on User A's project.
   - User B receives `403` attempting to read User A's saved report.
   - Non-admin user receives `403` on `GET /api/admin/users`.
5. **Path-traversal protection (`400`):**
   - `POST /api/scans/local`
   - `POST /api/apk/analyze-local`
   - `POST /api/binary/analyze-local`
6. **Upload validation (`400`):**
   - Invalid non-ZIP `.apk` rejected with `NOT_A_ZIP`.
7. **Intelligence endpoints:**
   - `/api/intelligence/strings` (including regex filtering)
   - `/api/intelligence/permissions`
   - `/api/intelligence/libraries`
   - `/api/visual/intelligence`
   - `/api/security/assessment`
8. **Reports & Exports:**
   - All 8 report types (`executive`, `apk`, `static`, `security`, `binary`, `libraries`, `comparison`, `technical`).
   - Reproducibility digest match across repeated JSON generations.
   - PDF export (`%PDF-1.4` header and `%%EOF` trailer).
   - HTML export and CSV export.
9. Empty-body `POST /api/auth/logout` (HTTP 200, no Fastify 415 error).
10. Full test account & data cleanup (`DELETE /api/user/data?deleteAccount=1`).

## Notes & Known Testing Limits

- **No browser automation executed in headless host:** Chrome remote debugging (`DevToolsActivePort`) was unavailable in this environment, so visual rendering, interactive Cytoscape hover/zoom, and mobile drawer CSS breakpoints were verified by TypeScript compilation and Vite production bundling rather than live screenshot capture.
- **No external targets contacted:** All tests run strictly offline against local synthetic buffers or read-only local binaries (`node.exe`).
- **Docker build untested on host:** Docker CLI is not installed on this Windows machine.
