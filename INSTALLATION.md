# Installation Guide

## Prerequisites

- **Node.js** `>= 22.23.4` (verified on `v26.15.1` — built-in `node:sqlite` required)
- **npm** `>= 10`
- **REA (`rea-agents` v7.2.0)** — automatically discovered from `REA_BIN_PATH`, your local `npx` cache, or `npx -y rea-agents@7.2.0`

No Docker, PostgreSQL, Redis, or Python installation is required to run locally.

## Local Setup

```powershell
git clone <your-repo-url> project-xray
cd project-xray
copy .env.example .env
npm install
npm run build
npm start
```

Visit **http://127.0.0.1:4174**.

## Development Mode

- Backend (auto-reload): `npm run dev`
- Frontend (Vite HMR with `/api` proxy to `:4174`): `npm run dev:web`

## Optional External Analysis Engines

Project X-Ray works immediately without these, and surfaces honest status badges when they are absent:

- **Ghidra 12.2+ & 64-bit JDK 25+** (`GHIDRA_INSTALL_DIR`) — full native binary pseudocode decompilation via REA.
- **Java + pinned `jadx-headless-mcp` JAR** (`REA_JADX_MCP_JAR`) — full Java/Kotlin method decompilation for APKs via REA.
- **APKTool & ADB** — additional Android resource decoding and live device inspection via REA.
- **AI Copilot Keys** (`.env`) — set `GEMINI_API_KEY` (or `COPILOT_PROVIDER=openai-compat` + `OPENAI_API_KEY`). Without a key, the Copilot runs in transparent **Deterministic Evidence Summary** mode.
