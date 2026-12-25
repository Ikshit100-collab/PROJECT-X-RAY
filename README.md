# PROJECT X-RAY

**AI-assisted software reverse-engineering, static security auditing, and application intelligence workstation** — inspired by **ANY.RUN, Radare2, Lab7, and ARGUS**, powered by pure-TypeScript offline engines and the unmodified **REA (`rea-agents` v7.2.0)** engine.

> **Live Deployment:** [https://project-x-ray-weld.vercel.app/](https://project-x-ray-weld.vercel.app/)  
> [![Live Demo](https://img.shields.io/badge/Live%20Demo-project--x--ray--weld.vercel.app-00e87b?style=flat-square&logo=vercel&logoColor=white)](https://project-x-ray-weld.vercel.app/)

## Core Modules

- **Core Offline APK Intelligence Engine** — safe ZIP reader (zip-bomb & Zip-Slip defenses), binary AXML `AndroidManifest.xml` decoder, `resources.arsc` resolver, app icon extraction, permissions, exported component auditing, network security config inspection, X.509/REA signing metadata, DEX & native ABI structure.
- **Advanced Static Analysis Lab** — pure TypeScript Dalvik DEX binary parser (`dex\n035–041`), package/class/method/field inventory, class hierarchy, reflection/crypto/WebView API detection, entropy-gated masked credential patterns, URL/domain extraction, and suspicious permission combinations (explicitly separating **Confirmed** vs **Heuristic** findings).
- **Binary Intelligence Explorer** — bounded/streaming offline parsers for **ELF32/64**, **PE32/PE32+**, **Mach-O 32/64**, and **Universal/FAT Mach-O**, with random-access **Hex/ASCII Viewer**, section/segment tree, symbols, imports/exports, relocations, entropy visualization, and metadata comparison.
- **String & Resource Intelligence** — 16-category indicator classifier, safe regex filtering, match highlighting, grouping, JSON/CSV export, and entity relationship graph (never contacts extracted domains/IPs).
- **Transparent Security Assessment Engine** — 14 documented rules, weighted risk score (`0–100`), explicit **Confirmed / Suspected / Informational** tiers, and full remediation guidance.
- **Software Comparison Engine** — real content-based diff across 16 APK dimensions and binary metadata with exportable reports.
- **Visual Intelligence Workspace** — 10 forensic views powered by **Cytoscape.js** & **Recharts** (zoom, pan, search, node inspector, expand/collapse, edge filtering, PNG export, file tree, binary entropy map, and investigation timeline).
- **X-RAY COPILOT** — evidence-grounded AI investigation assistant with interchangeable providers (Offline Evidence Analyst, Google Gemini, OpenAI/Compatible, Anthropic Claude), AES-256-GCM encrypted key vault, and contextual slide-over drawer across every investigation page.
- **X-RAY LAB** — controlled dynamic-analysis integration interface with explicit 4-point authorization gate, isolated virtual network policies, hard resource/time caps, append-only session logs, external observation JSON importer, and static-vs-dynamic correlation. Never executes uploads on the application server.
- **External Intelligence Layer** — optional OSV, NIST NVD v2.0, hash-only VirusTotal (strictly no file uploads), npm/Maven/PyPI metadata, and offline Android Developer Documentation with SQLite TTL caching, rate limits, and AES-256-GCM key storage.
- **Reporting & Documentation Engine** — 8 report types with deterministic reproducible SHA-256 digests, exported as **PDF 1.4**, **HTML**, **JSON**, or **CSV**.
- **Multi-User Security & Storage** — local `node:sqlite` migrations (`v1`–`v6`) plus isolated **`xray` schema for Supabase PostgreSQL** (`db/supabase.schema.sql`, RLS enabled on all 23 tables), `scrypt` password hashing, RBAC (`admin` / `analyst` / `viewer`), HTTP security headers (CSP, X-Frame-Options, nosniff), strict CORS allowlist, and audit logs.

## Quick Start (Local Full Stack)

```powershell
cd project-xray
npm install
npm run build
npm test
npm start
```

Open **http://127.0.0.1:4174**.

## Cloud Deployment (Vercel + Supabase)

- **Vercel:** Configured via [vercel.json](vercel.json) with React/Vite SPA (`apps/web/dist`) and Node.js serverless API handler (`api/index.mjs`) routing `/api/*` cleanly to valid JSON.
- **Supabase:** Isolated 23-table schema with RLS enabled in [db/supabase.schema.sql](db/supabase.schema.sql).

## Documentation Index

- [INSTALLATION.md](INSTALLATION.md) — prerequisites, local setup, and optional engines
- [ARCHITECTURE.md](ARCHITECTURE.md) — system layers, data flow, and storage schema
- [SECURITY.md](SECURITY.md) — threat model, upload defenses, auth/RBAC, and responsible use
- [API_DOCUMENTATION.md](API_DOCUMENTATION.md) — complete REST & SSE endpoint reference
- [TESTING.md](TESTING.md) — running unit, engine, and live E2E integration tests
- [DEPLOYMENT.md](DEPLOYMENT.md) — single-port Node deployment, Docker, and cloud deployment
- [XRAY_LAB_INFRASTRUCTURE.md](XRAY_LAB_INFRASTRUCTURE.md) — isolated emulator runner contract & missing-infra checklist
