# PROJECT X-RAY — Deployment Guide

PROJECT X-RAY runs as a single-port Node.js server (`127.0.0.1:4174` by default) that serves both the Fastify 5 REST/SSE API and the compiled React/Vite frontend (`apps/web/dist`).

## Option 1: Local Production Build (Windows / macOS / Linux)

**Prerequisites:**
- Node.js `>= 22.23.4` (required for built-in `node:sqlite`). Tested on Node.js `v26.15.1`.
- Optional: cached or globally available `rea-agents` (`v7.2.0`), or set `REA_BIN_PATH`.

```bash
cd project-xray
cp .env.example .env      # Optional; defaults work with zero secrets
npm install
npm run check
npm run build
npm test
npm start
```

Open `http://127.0.0.1:4174`.

## Option 2: Docker & Docker Compose

> **Note:** Docker is not installed on the build verification host, so the image build could not be executed locally. Review and run the commands below in an environment with Docker Engine / Docker Desktop installed.

```bash
cd project-xray
docker compose up --build -d
```

- Exposes `127.0.0.1:4174:4174` (loopback-only by default to avoid accidental public exposure).
- Persists SQLite DB, artifacts, and evidence under `./data:/app/data`.
- Configure optional AI Copilot keys via `.env` or container environment variables (`COPILOT_PROVIDER`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, etc.).

## Environment Variables

See `.env.example` for the full secret-free template:

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` inside Docker) |
| `PORT` | `4174` | HTTP listening port |
| `XRAY_DATA_DIR` | `./data` | SQLite database, uploaded artifacts, evidence bundles |
| `REA_BIN_PATH` | auto-discovered | Explicit path to `rea-agents/scripts/rea.mjs` |
| `MAX_UPLOAD_BYTES` | `104857600` (100 MB) | Multipart upload size limit |
| `UPLOAD_RETENTION_HOURS` | `24` | Auto-cleanup retention window for uploaded artifacts |
| `COPILOT_PROVIDER` | `deterministic` | `gemini`, `openai-compat`, or deterministic fallback |
| `GEMINI_API_KEY` | unset | Optional Gemini API key |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model ID |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Optional OpenAI-compatible base URL |
| `OPENAI_API_KEY` | unset | Optional OpenAI-compatible API key |
| `OPENAI_MODEL` | `gpt-4o-mini` | Optional OpenAI-compatible model ID |

## Production Security Checklist

1. **First Admin Account:** On a fresh database (`users` table empty), the first registered account automatically receives the `admin` role. Register your administrator account immediately after first boot.
2. **Reverse Proxy & TLS:** Terminate HTTPS in front of `127.0.0.1:4174` (Nginx, Caddy, Cloudflare Tunnel, or Traefik) before exposing externally.
3. **CORS:** Update `origin: true` in `apps/api/src/server.ts` to an explicit origin allowlist for multi-domain deployments.
4. **PostgreSQL Scale-Out:** For multi-node deployments, provision PostgreSQL using `db/postgres.schema.sql` and replace the `node:sqlite` adapter in `apps/api/src/store.ts`.
5. **Optional Heavy Tooling:** Ghidra, JDK 25+, JADX, APKTool, ADB, WABT, YARA, and TShark can be installed separately to light up additional `rea-agents` providers automatically.
6. **Backups:** Back up `data/project-xray.sqlite` (using SQLite online backup or while stopped) and `data/evidence/`. Uploaded raw artifacts are intentionally ephemeral (`UPLOAD_RETENTION_HOURS`).
