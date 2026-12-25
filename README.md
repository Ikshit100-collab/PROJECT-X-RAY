# PROJECT X-RAY

**AI-assisted software reverse-engineering, static security auditing, and application intelligence platform** — built around the unmodified **REA (`rea-agents` v7.2.0)** engine.

## Core Modules

- **Core Offline APK Intelligence Engine** — safe ZIP reader (zip-bomb & Zip-Slip defenses), binary AXML `AndroidManifest.xml` decoder, `resources.arsc` resolver, app icon extraction, permissions, exported component auditing, network security config inspection, X.509/REA signing metadata, DEX & native ABI structure.
- **Advanced Static Analysis Lab** — pure TypeScript Dalvik DEX binary parser (`dex\n035–041`), package/class/method/field inventory, class hierarchy, reflection/crypto/WebView API detection, entropy-gated masked credential patterns, URL/domain extraction, and suspicious permission combinations (explicitly separating **Confirmed** vs **Heuristic** findings).
- **Binary Intelligence Explorer** — bounded/streaming offline parsers for **ELF32/64**, **PE32/PE32+**, **Mach-O 32/64**, and **Universal/FAT Mach-O**, with random-access **Hex/ASCII Viewer**, section/segment tree, symbols, imports/exports, relocations, entropy visualization, and metadata comparison.
- **String & Resource Intelligence** — 15-category indicator classifier, safe regex filtering, match highlighting, grouping, JSON/CSV export, and entity relationship graph (never contacts extracted domains/IPs).
- **Transparent Security Assessment Engine** — 14 documented rules, weighted risk score (`0–100`), explicit **Confirmed / Suspected / Informational** tiers, and full remediation guidance.
- **Software Comparison Engine** — real content-based diff across 16 APK dimensions and binary metadata with exportable reports.
- **Visual Intelligence Workspace** — 10 forensic views powered by **Cytoscape.js** & **Recharts** (zoom, pan, search, node inspector, expand/collapse, edge filtering, PNG export, file tree, binary entropy map, and investigation timeline).
- **Reporting & Documentation Engine** — 8 report types with deterministic reproducible SHA-256 digests, exported as **PDF 1.4**, **HTML**, **JSON**, or **CSV**.
- **Multi-User Backend** — versioned SQLite migrations (`node:sqlite`), `scrypt` password hashing, session tokens, RBAC (`admin` / `analyst` / `viewer`), owner isolation, investigation notes, saved reports, rate limiting, path-traversal guards, automatic upload retention cleanup, and audit logs.

## Quick Start

```powershell
cd c:\Users\Gd\Desktop\project-xray
npm install
npm run build
npm start
```

Open **http://127.0.0.1:4174**.

## Documentation Index

- [INSTALLATION.md](INSTALLATION.md) — prerequisites, local setup, and optional engines
- [ARCHITECTURE.md](ARCHITECTURE.md) — system layers, data flow, and storage schema
- [SECURITY.md](SECURITY.md) — threat model, upload defenses, auth/RBAC, and responsible use
- [API_DOCUMENTATION.md](API_DOCUMENTATION.md) — complete REST & SSE endpoint reference
- [TESTING.md](TESTING.md) — running unit, engine, and live E2E integration tests
- [DEPLOYMENT.md](DEPLOYMENT.md) — single-port Node deployment, Docker, and scaling to PostgreSQL
