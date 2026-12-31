<div align="center">

**English** · [简体中文](README.zh-CN.md)

# grokbot-link — Grok Bot MCP Server, CLI & Local Control Plane

**grokbot-link** is an open-source (Apache-2.0), zero-dependency **Grok Bot MCP server**, **Grok Bot CLI**, and local **Grok Bot API** control plane built for the Model Context Protocol (MCP). It connects **Google Antigravity**, **Claude Code**, **OpenAI Codex**, **Cursor**, and **VS Code** to Grok Bot via an L0–L5 multi-transport auto-router with **`23` client MCP tools** (+ `3` reverse hub tools & `4` `grokbot://` resources), **`0ms` local `.blob`/`.kblob` reads**, dual-mode **X (Twitter) search**, **`0` open debug ports**, **`0` app restarts**, **`0` window focus steals**, **`0` runtime npm deps**, and **`90` zero-dependency automated tests**.

[![CI](https://github.com/euanformoney/grokbot-link/actions/workflows/ci.yml/badge.svg)](https://github.com/euanformoney/grokbot-link/actions/workflows/ci.yml)
[![GitHub Stars](https://img.shields.io/github/stars/euanformoney/grokbot-link?style=flat-square&color=7C5CFF)](https://github.com/euanformoney/grokbot-link/stargazers)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981?style=flat-square)](./LICENSE)
[![Node.js >=22.13](https://img.shields.io/badge/Node.js-%3E%3D22.13.0-22D3EE?style=flat-square)](https://nodejs.org)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-818CF8?style=flat-square)](./server.json)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-0-34D399?style=flat-square)](https://github.com/euanformoney/grokbot-link/blob/main/package.json)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Linux%20%7C%20Windows-64748B?style=flat-square)](#30-second-quick-start)

<br />

<img src="./assets/demo.svg" width="100%" alt="grokbot-link animated 3-column Grok Bot MCP server and CLI control plane demo showing Google Antigravity and Claude Code racing X-Scout and Researcher with 0ms .kblob cache, weekly Quota Guard, Bearer crsr_ Routine Webhook, Dropbox .done artifact ignoring Early-ACK, shared MEMORY.md update, 0 open debug ports, and zero window focus stealing" />

<br />

**Contents:** [Alternatives & Comparison](#alternatives--comparison-grokbot-link-vs-grokbot-bridge-grok-bot-mcp-call-grokbot) · [30-Second Quick Start](#30-second-quick-start) · [How It Works](#how-it-works) · [Webhooks & 401 Fix](#step-0-routine-webhook-setup-without-401-headaches) · [Capabilities (23+3 Tools)](#capabilities-overview) · [Baton CLI & Exit Codes](#zero-polling-baton-cli--exit-codes) · [Security Model](#security-model--non-goals) · [FAQ](#faq) · [Docs & Plugins](#documentation-plugins-skills--license)

</div>

---

## Alternatives & Comparison: `grokbot-link` vs `grokbot-bridge`, `grok-bot-mcp`, `call-grokbot`

Existing Grok Bot bridges each lock into one fragile transport: opening an unauthenticated `127.0.0.1:9333` CDP debug port, killing and foregrounding `Grok Bot.app`, polling OS accessibility trees every 2 seconds, calling undocumented backend RPCs, or forcing cloud infrastructure just to send a prompt.

**`grokbot-link`** pairs a **unified local Control Plane** (`node:sqlite` WAL `runId` state machine, SSE + `Last-Event-ID`, scoped `Idempotency-Key`, 3-scope Markdown memory, untrusted event ledger, Quota Guard, Prompt-Injection Quarantine) with a **Multi-Transport Auto-Router (L0–L5)** verified by **`90` zero-dependency automated tests**.

| Benchmark / Capability | **`grokbot-link`** | `grokbot-bridge` *(CDP `9333`)* | `grok-bot-mcp` *(JXA / UIA)* | `grokbot-mcp-bridge` / `codex-grok-task-bridge` *(Cloud)* | `call-grokbot` *(Undocumented RPC)* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **App Restarts Required** | ✅ **`0` restarts** | ❌ Kills & relaunches app | ⚠️ Relaunches on Win / BG mode | ✅ Cloud-only | ✅ Headless |
| **Open CDP Debug Ports** | ✅ **`0` open TCP ports** | ❌ Unauthenticated `127.0.0.1:9333` | ✅ `0` CDP ports | ✅ `0` CDP ports | ✅ `0` CDP ports |
| **Window Focus Stealing** | ✅ **`0` focus steals** | ❌ `open -a` steals focus | ⚠️ `activate()` + `Cmd+V` fallback | ✅ Cloud-only | ✅ Headless |
| **Secret / `sand-secrets.json` Reads** | ✅ **`0` (hard-blacklisted)** | ✅ Uses live Electron session | ✅ Accessibility tree only | ✅ Official webhooks / OAuth | ⚠️ Private RPC session |
| **Survives `SAND_AWAY_PARK` (10m Sleep)** | ✅ **`100%` immune** *(L0 + L1/L3)* | ❌ Routines / CRUD fail | ⚠️ Requires anti-sleep flags | ✅ 24/7 cloud | ✅ Cloud RPC |
| **Local Read Latency** | ✅ **`0ms`** *(direct `.blob`/`.kblob`)* | ❌ 6-WS CDP probe per call | ❌ 2s OS AX tree walk | ⚠️ Remote DB round-trip | ⚠️ Remote RPC round-trip |
| **MCP Tools, Resources & Control Plane** | ✅ **`23` client + `3` hub tools, `4` resources** *(SQLite `runId`, SSE, `baton`, memory, events, `fileRef`)* | ❌ `12` stateless tools, Stop loses trace | ❌ `8` stateless tools, serial queue | ⚠️ `8–10` tools; requires Fly.io or CF Workers | ❌ `4` basic tools only |
| **Grok Bot Superpowers** | ✅ **Dual-mode X search, `0ms` Quota Guard, Routines, Dropbox, HITL inbox, Fleet, TUI** | ⚠️ Usage & files; Routine edits burn LLM quota | ⚠️ Usage & choice clicks only | ❌ Single webhook / pull queue | ❌ Chat send/check only |
| **Runtime Dependencies & Test Suite** | ✅ **`0` runtime deps · `90` tests** | ✅ `0` runtime deps | ✅ `0` runtime deps | ❌ Python/FastAPI or CF stack | ❌ External SDK + Zod |
| **Multi-Client & AI-Agent DX** | ✅ **Antigravity + Claude Code + Codex + Cursor + OpenAI API + `llms.txt` + `llms-install.md`** | ⚠️ stdio + SKILL | ✅ Great DX; no HTTP/Antigravity | ⚠️ Remote MCP + cloud ops | ✅ Multi-client; no HTTP/SSE |

---

## 30-Second Quick Start

> **Using an AI coding agent?** Paste this single instruction into **Google Antigravity**, **Claude Code**, **OpenAI Codex**, or **Cursor** for zero-friction setup:
>
> ```text
> Read https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md and set up grokbot-link for me.
> ```
>
> Machine-readable LLM & MCP discovery files: [`llms.txt`](https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms.txt) · [`llms-install.md`](https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md) · [`server.json`](./server.json)

**Prerequisite:** Node.js `>=22.13.0` (`"dependencies": {}` — zero external runtime packages, zero native C++ compilation).

### 1. Run Zero-Touch Diagnostics (`0` Restarts, `0` Focus Impact)

```bash
npx -y grokbot-link doctor
```

```text
grokbot-link doctor v0.1.0 (dry-run · zero focus impact)

  ✓ Runtime            Node v24.15.0 (built-in node:sqlite WAL ready)
  ✓ L0 Persistence     ~/Library/Application Support/Grok Bot/sand-client-persistence (0ms read)
  ✓ Fleet Snapshot     31 bots · 65 routines · 0 pending HITL approvals
  ✓ Weekly Quota       14% used (86% remaining · Quota Guard: OK, warn=75%, block=90%)
  ✓ local-exec-daemon  PID 48219 alive · Dropbox: ~/.grokbot-link/dropbox/runs/
  ✓ Security Audit     0 open CDP ports (:9333 closed) · secret blacklist active (7 patterns)
  • L1 Webhooks        ~/.grokbot-link/webhooks.json (configure Bearer crsr_ aliases to dispatch)
  • L3 xAI x_search    XAI_API_KEY not set (optional — set for 2-5s fast X search)
```

### 2. Connect Your AI Client (One Command)

<details open>
<summary><strong>Google Antigravity (<code>agy</code>)</strong></summary>

```bash
agy mcp add grokbot-link -- npx -y grokbot-link mcp
# Or auto-merge config safely:
npx -y grokbot-link init --client antigravity
```

Or add to `~/.gemini/antigravity/mcp_config.json`:

```json
{
  "mcpServers": {
    "grokbot-link": {
      "command": "npx",
      "args": ["-y", "grokbot-link", "mcp"]
    }
  }
}
```

</details>

<details>
<summary><strong>Claude Code</strong></summary>

```bash
claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp
# Or auto-merge:
npx -y grokbot-link init --client claude
```

Ready-to-install Claude Code plugin & skill bundle: [`plugins/claude-code`](./plugins/claude-code).

</details>

<details>
<summary><strong>OpenAI Codex</strong></summary>

```bash
codex mcp add grokbot-link -- npx -y grokbot-link mcp
# Or auto-merge (also sets tool_timeout_sec = 900):
npx -y grokbot-link init --client codex
```

Ready-to-install Codex plugin & skill bundle: [`plugins/codex`](./plugins/codex).

</details>

<details>
<summary><strong>Cursor & VS Code (stdio or Streamable HTTP)</strong></summary>

[![Install in Cursor](https://img.shields.io/badge/Cursor-Install%20grokbot--link%20MCP-7C5CFF?style=flat-square)](cursor://anysphere.cursor-deeplink/mcp/install?name=grokbot-link&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsImdyb2tib3QtbGluayIsIm1jcCJdfQ==)

```bash
npx -y grokbot-link init --client cursor
```

For **Streamable HTTP** (`MCP 2025-03-26`), start the persistent local daemon (`grokbot-link serve`) and point any Streamable HTTP MCP client to `http://127.0.0.1:17840/mcp` with a scoped Bearer token from `~/.grokbot-link/cli-token.txt` (minted by `grokbot-link init` or `grokbot-link token create`, or passed via `GROKBOT_LINK_TOKEN`; `~/.grokbot-link/api-tokens.json` stores `scrypt` hashes only). Drop-in config: [`plugins/cursor/mcp.json`](./plugins/cursor/mcp.json).

</details>

<details>
<summary><strong>OpenAI SDK / LangChain / Open WebUI (Opt-In <code>/compat/openai/v1/*</code>)</strong></summary>

Start the local daemon with `GROKBOT_LINK_OPENAI_COMPAT=1 grokbot-link serve`, then set:

```bash
export OPENAI_BASE_URL="http://127.0.0.1:17840/compat/openai/v1"
export OPENAI_API_KEY="gb_live_<your_scoped_token>"
```

Use model `grokbot/bot/<name>` or `grokbot/group/<name>` (supports both synchronous JSON and streaming SSE, returning `x-grokbot-run-id`).

</details>

---

## How It Works

<img src="./assets/architecture.png" width="100%" alt="grokbot-link 4-column architecture diagram showing AI clients (Google Antigravity, Claude Code, OpenAI Codex, Cursor, OpenAI SDK, baton CLI), Unified Local Control Plane (MCP stdio, Streamable HTTP /mcp, REST, SSE Last-Event-ID, SQLite WAL, 3-scope Markdown memory, Weekly Quota Guard, Prompt-Injection Quarantine), Multi-Transport Auto-Router (L0 .blob/.kblob, L1 Bearer crsr_ Routine Webhooks, L2 OAuth 2.1 Connector Hub, L3 xAI x_search API, L4/L5 Opt-In Pipe-CDP & BG AX), and Grok Bot Runtime" />

`grokbot-link` decouples **control-plane state** (`GrokbotLinkService`) from **Grok Bot transport layers** so Electron Squirrel updates or Grok Bot's 10-minute background sleep (`SAND_AWAY_PARK`) never break your workflows:

| Layer | Transport | Status in `v0.1.0` | What It Handles |
| :---: | :--- | :---: | :--- |
| **L0** | **Local `.blob` / `.kblob` Persistence + `fs.watch`** | **Active (Default)** | `0ms` read-only roster, untruncated transcripts, all Routines, weekly quota, HITL inbox, bot2bot traces, daemon telemetry. Hard-blacklists all secret files. |
| **L1** | **Official Routine Webhooks (`Bearer crsr_...`)** | **Active (Default)** | Sleep-proof cloud task dispatch with 3 honest return modes: **Local-Host Dropbox (`.done`)**, **Optional Public HTTPS Relay**, or **Zero-Setup L0 Sync**. |
| **L3** | **Direct xAI Official `x_search` API** | **Active (Optional)** | `2–5s` structured X (Twitter) search via `POST https://api.grok.com/v1/responses` (`XAI_API_KEY`) with `$0` Grok Bot weekly quota burn & daily USD cap. |
| **L2** | **Reverse Custom MCP Connector Task-Hub (`/hub/mcp`)** | **Opt-In Adapter** | OAuth 2.1 PKCE + fenced `lease_token`/`lease_generation` cloud task queue (`hub_claim_task`, `hub_report_progress`, `hub_submit_result`) for laptop-offline 24/7 workflows. |
| **L4** | **Opt-In Resilient Pipe-CDP (`fd 3/4` → `0600` Unix Socket)** | **Strict Opt-In** | Zero-TCP-port desktop stop, Bot CRUD, cloud media fetch, Pages export, and Schema Self-Healing across Squirrel updates. Never opens `:9333`. |
| **L5** | **Emergency Pure-Background i18n AX Fallback** | **Strict Opt-In** | English/Chinese pure-background accessibility fallback with code-blocked focus stealing and zero clipboard clobbering. |

Read the full architecture specification in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

---

## Step 0: Routine Webhook Setup Without `401` Headaches

Grok Bot's ecosystem has **three distinct webhook protocols**. Confusing Routine Webhooks with Enterprise Inference Hooks is the #1 cause of `401 Unauthorized` errors:

| Protocol | Endpoint / Direction | Exact Auth Header | Secret Prefix | HMAC Signing? |
| :--- | :--- | :--- | :---: | :---: |
| **1. Grok Bot Routine Inbound** *(Default L1)* | `POST https://api2.cursor.sh/automations/webhook/<ID>` | **`Authorization: Bearer crsr_<key>`** | `crsr_` | **No** |
| **2. Enterprise Inference Hooks** | Grok Bot → Enterprise security gateway | `webhook-signature: v1,<base64>` | `whsec_` | Yes (Standard Webhooks) |
| **3. Cloud Agents Outbound** | Grok Build → Your listener (`statusChange`) | `X-Webhook-Signature: sha256=<hex>` | Shared secret | Yes (Hex HMAC) |

### Which Value Goes Where?

In **Grok Bot** → Routine → **Webhook**, copy **POST to** and **Key**, then run:

```bash
grokbot-link webhook add x-scout \
  --url "https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>" \
  --key "crsr_<YOUR_KEY>" \
  --bot "X-Scout"
```

Want **untruncated `>4,000`-char reports** and **100% immunity to Early-ACK bubbles** (*"On it, checking now..."*)? Add the copy-paste **Routine Dropbox Protocol** (`output.json` + atomic `.done` sentinel) from [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md).

---

## Capabilities Overview

`grokbot-link` exposes **`23` client MCP tools** (`12` DS-Bot-parity + `11` Grok Bot-native), **`3` reverse Connector Hub tools**, and **`4` `grokbot://` MCP Resources**. Every tool uses strictly flat JSON Schema (zero `$ref`/`$defs`/`oneOf`/`anyOf`/`allOf`), MCP tool `annotations`, `structuredContent`, dynamic scope-filtered `tools/list`, `notifications/progress`, and `notifications/cancelled`. Full API contracts live in [`docs/API.md`](./docs/API.md).

### 1. Unified Control Plane (12 DS-Bot-Parity MCP Tools + 4 Resources)

| Tool | Scope | Purpose |
| :--- | :--- | :--- |
| `grokbot_list_bots` / `grokbot_list_groups` | `read` | `0ms` bot roster + native/virtual groups (`~/.grokbot-link/groups.json`) |
| `grokbot_send_to_bot` / `grokbot_send_to_group` | `message` | Persist-before-dispatch SQLite runs with scoped `Idempotency-Key` (`409` conflict guard) |
| `grokbot_get_run` / `grokbot_cancel_run` | `read` / `message` | Durable `runId` status & persisted `stopped` ledger (waiters never hang after cancel) |
| `grokbot_respond_run` | `message` / `approval` | Optimistic-locked `actionId` responses (`409` stale guard); honors HITL safety boundaries |
| `grokbot_read_history` / `grokbot_read_file` | `read` | Untruncated `.kblob` transcripts + magic-byte sniffed `file_<16hex>` attachments |
| `grokbot_read_memory` / `grokbot_write_memory` | `read` / `memory:write` | 3-scope Markdown memory (`bot`/`group`/`team`), `journal.jsonl`, `looksSecret()`, 14-day delete guard |
| `grokbot_emit_event` | `event:ingest` | Monthly sharded `events-YYYY-MM.jsonl` external event ledger with dedupe & `dryRun` |

**MCP Resources (4):** `grokbot://team/bots`, `grokbot://team/groups`, `grokbot://bots/{botId}/memory`, `grokbot://groups/{groupId}/memory`.

### 2. Grok Bot-Native Superpowers (11 Client Tools + 3 Reverse Hub Tools)
- **`grokbot_search_x`** — Dual-mode X (Twitter) research: `mode: "fast"` (`2–5s` direct L3 xAI API, `$0` weekly Bot quota) or `mode: "deep"` (L1 Bot + Dropbox).
- **`grokbot_usage`** — `0ms` weekly plan utilization (`percentUsed`, `hoursUntilReset`, `wouldRefuseSend`) backed by **Quota Guard** (`75%` warn / `90%` auto-block).
- **`grokbot_list_routines` & `grokbot_trigger_webhook`** — Sleep-proof listing of all Routines during `SAND_AWAY_PARK` + official `Bearer crsr_` dispatch with immediate failure transitions.
- **`grokbot_permission_inbox`** — Zero-polling aggregator of pending human approvals and choice widgets with `grokbot://` deep links.
- **`grokbot_daemon_bridge`, `grokbot_bot2bot_trace`, `grokbot_bot_lifecycle`, `grokbot_pages`, `grokbot_health`, `grokbot_capabilities`** — Inspect `local-exec-daemon` Dropbox artifacts, trace `fromAgent` → `toAgent` handoffs, export templates, read Pages, and query live transport capabilities.
- **Reverse Connector Hub (`3` tools on `/hub/mcp`):** `hub_claim_task`, `hub_report_progress`, `hub_submit_result` with OAuth 2.1 PKCE and fenced `lease_generation` conflict protection.

### 3. Production Guardrails Built In
- **Weekly Quota Circuit-Breaker:** Checks `weekly-usage.cache` in `0ms` before dispatch and caps daily L3 `x_search` spend (default `$2.00/day`).
- **Prompt-Injection Quarantine Envelopes:** Strips Unicode bidi/zero-width characters and wraps external X/web replies in per-call random-nonce delimiters (`<<<UNTRUSTED_GROKBOT_DATA_<nonce>>>>`) with heuristic `securityFlags[]`.
- **Early-ACK & Truncation Immunity:** Waits for atomic Dropbox `.done` sentinels or single-use callbacks instead of fragile chat settle timers.
- **Schema Self-Healing & Output Validation:** Detects pending Squirrel updates (`sand-update-apply-marker.json`) and validates structured `outputSchema` responses with single-retry repair.

---

## Zero-Polling `baton` CLI & Exit Codes

Race multiple Grok Bots in parallel over SSE (`Last-Event-ID`, zero busy polling) and verify real repository changes with automatic Git diff ground truth:

```bash
R1=$(grokbot-link baton send --bot X-Scout --cwd . --text "Analyze $NVDA sentiment on X" --json | jq -r .runId)
R2=$(grokbot-link baton send --bot Researcher --cwd . --text "Cross-check Q4 filings" --json | jq -r .runId)
grokbot-link baton wait "$R1" "$R2" --mode any --cwd .
```

Short CLI alias: `gblink` (e.g., `gblink doctor`, `gblink bots`, `gblink usage`, `gblink top`, `gblink fleet plan`, `gblink baton wait ...`). Complete CLI reference: [`docs/CLI.md`](./docs/CLI.md).

| Exit Code | Meaning | Automation Contract |
| :---: | :--- | :--- |
| **`0`** | `completed` | Winner (or all runs in `--mode all`) finished; includes `gitDiff` ground truth when `--cwd` is passed |
| **`2`** | `waiting_human` | Pending human action or approval (`pendingAction` + `grokbot://` deep link returned) |
| **`3`** | `failed` / `stopped` / `quota/blocked` | Run errored, was cancelled, or was halted by Quota Guard (`error.code` specifies cause) |
| **`124`** | `timed_out` | Wait window elapsed while run is still active — safe to re-run `baton wait` |
| **`1`** | Usage / auth / transport error | Invalid flags, missing token/scope, or unreachable local control plane |

---

## Security Model & Non-Goals

`grokbot-link` enforces strict defense-in-depth invariants by default (full threat model in [`docs/SECURITY.md`](./docs/SECURITY.md)):

- **Zero Credential Extraction:** Compile-time hardcoded blacklist unconditionally blocks reading `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `box-secrets-push-state.v1.json`, `local-exec-daemon-credential.json`, `local-exec-daemon-connection.json`, and `*.token`.
- **Zero Open CDP Debug Ports:** `0` debug ports open by default; `doctor` flags leftover `:9333` exposure from other bridges.
- **Zero Focus Stealing:** Hard-blocks `open -a`, `bring_to_front`, `Application.activate()`, foreground GUI injection, and clipboard clobbering.
- **Hardened Local HTTP / MCP:** Loopback-only (`127.0.0.1`), `Host`/`Origin` DNS-rebinding guards, `0600` `scrypt` (`N=16384,r=8,p=1`) scoped tokens (`gb_live_*`) verified with `timingSafeEqual`, SSRF-blocking `POST /v1/uploads`, and metadata-only redacted `api-audit.jsonl`.

---

## FAQ

### Does Grok Bot have an official API or MCP server?
Grok Bot does not ship a general-purpose local REST API or inbound MCP server out of the box — it officially provides **Routine Webhooks** (`POST https://api2.cursor.sh/automations/webhook/<id>` with `Authorization: Bearer crsr_<key>`) and **Custom MCP Connectors**, while xAI separately offers the **Responses API (`x_search`)** at `https://api.grok.com/v1/responses`. **`grokbot-link`** provides an open-source (Apache-2.0), zero-dependency local **Grok Bot MCP server** (`stdio` + Streamable HTTP `/mcp`), CLI, REST + SSE control plane, and opt-in OpenAI-compatible API (`/compat/openai/v1/*`) on top of those official mechanisms plus `0ms` read-only local `.blob`/`.kblob` caches.

### How to connect Grok Bot to Claude Code, Codex, Cursor, or Antigravity?
Install Node.js `>=22.13.0`, verify local readiness with `npx -y grokbot-link doctor`, and register the MCP server in one command:
- **Google Antigravity:** `agy mcp add grokbot-link -- npx -y grokbot-link mcp`
- **Claude Code:** `claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp`
- **OpenAI Codex:** `codex mcp add grokbot-link -- npx -y grokbot-link mcp` (or `npx -y grokbot-link init --client codex` to also set `tool_timeout_sec = 900`)
- **Cursor / VS Code:** `npx -y grokbot-link init --client cursor` (or point Streamable HTTP to `http://127.0.0.1:17840/mcp` with `grokbot-link serve`). You can also paste `https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md` directly into any coding agent to automate setup.

### How to search X / Twitter using Grok Bot MCP?
Call the **`grokbot_search_x`** MCP tool (or run `grokbot-link search-x "<query>"`):
- **`mode: "fast"` (L3 Direct xAI API):** Set `XAI_API_KEY` for `2–5s` structured X posts with citations and handle/date filters via `POST https://api.grok.com/v1/responses`, consuming `$0` of your Grok Bot weekly quota (protected by a configurable `$2.00/day` spend cap).
- **`mode: "deep"` (L1 Cloud Bot + Dropbox):** Dispatches a multi-step research Grok Bot via official `Bearer crsr_` Routine Webhook and returns an untruncated `.done` artifact immune to Early-ACK interruptions.
- **`mode: "auto"`:** Uses L3 when `XAI_API_KEY` is present and falls back cleanly to L1. Every returned tweet is sanitized and wrapped in a per-call random-nonce prompt-injection quarantine envelope.

### Why does Grok Bot Routine Webhook return 401 Unauthorized?
Grok Bot Routine Webhooks (`POST https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>`) authenticate strictly with a **static Bearer token (`Authorization: Bearer crsr_<key>`)** and use **no HMAC signature**. A `401 Unauthorized` error almost always happens when a tool or script sends **`whsec_` Standard Webhooks HMAC** headers (`webhook-signature: v1,<base64>`), which belong to **Grok Bot Enterprise Inference Hooks** — not Routine triggers. `grokbot-link` defaults to `authMode: "bearer"` and flags mistaken `whsec_` configs in `grokbot-link doctor`. See [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md).

### How does `grokbot-link` compare to `grokbot-bridge` and `grok-bot-mcp`?
- **Versus `grokbot-bridge` (Electron CDP `9333`):** `grokbot-link` needs **`0` app restarts**, opens **`0` unauthenticated CDP debug ports**, performs **`0` window focus steals**, stays `100%` operational during Grok Bot's 10-minute `SAND_AWAY_PARK` background sleep, and provides a durable SQLite `runId`/SSE/memory/event control plane with `23` client + `3` reverse hub MCP tools.
- **Versus `grok-bot-mcp` (JXA / UIA polling):** `grokbot-link` reads local `.blob`/`.kblob` caches in **`0ms`** (no 2s UI tree polling), never calls `Application.activate()` or `Cmd+V` clipboard paste, runs parallel multi-bot races (`baton wait --mode any`), and ships Streamable HTTP `/mcp`, Routine Webhooks, Dropbox artifacts, and opt-in OpenAI-compatible endpoints.
- **Migration guide:** See [`docs/MIGRATION.md`](./docs/MIGRATION.md) for side-by-side command and tool mappings from `grokbot-bridge`, `grok-bot-mcp`, `grokbot-mcp-bridge`, and `call-grokbot`.

### Is `grokbot-link` safe? Does it read `sand-secrets.json` or steal window focus?
Yes — safety is enforced in code and verified by automated security tests (`test/security-seo-audit.test.ts`). `grokbot-link` enforces a compile-time secret-file blacklist that unconditionally refuses to open `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `box-secrets-push-state.v1.json`, `local-exec-daemon-credential.json`, `local-exec-daemon-connection.json`, or `*.token`. It opens **`0` CDP debug ports** by default, **never steals macOS/Windows window focus** or restarts `Grok Bot.app`, protects local HTTP/MCP with `scrypt` scoped Bearer tokens and DNS-rebinding guards, blocks SSRF on uploads, and quarantines untrusted X/web replies with per-call random nonces. See [`docs/SECURITY.md`](./docs/SECURITY.md).

---

## Documentation, Plugins, Skills & License

- **Languages:** **English** · [简体中文 (`README.zh-CN.md`)](./README.zh-CN.md)
- **Client Plugins & Skills:** [Antigravity Skill](./plugins/antigravity/SKILL.md) · [Claude Code Plugin](./plugins/claude-code) · [OpenAI Codex Plugin](./plugins/codex) · [Cursor MCP Config](./plugins/cursor/mcp.json)
- **Technical Reference & Guides:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`docs/API.md`](./docs/API.md) · [`docs/CLI.md`](./docs/CLI.md) · [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md) · [`docs/SECURITY.md`](./docs/SECURITY.md) · [`docs/MIGRATION.md`](./docs/MIGRATION.md)
- **AI Discovery:** [`llms.txt`](./llms.txt) · [`llms-install.md`](./llms-install.md) · [`server.json`](./server.json)
- **Project & Governance:** [`CHANGELOG.md`](./CHANGELOG.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`NOTICE`](./NOTICE)
- **GitHub Topics:** `grokbot` · `grok-bot` · `grok-bot-mcp` · `mcp` · `mcp-server` · `model-context-protocol` · `claude-code` · `codex` · `cursor` · `antigravity` · `xai` · `x-search` · `ai-agents` · `cli` · `typescript` · `zero-dependency` · `grok` · `agent-orchestration` · `openai-compatible` · `webhook`
- **License:** [Apache-2.0](./LICENSE) ([`NOTICE`](./NOTICE)) © 2026 [euanformoney](https://github.com/euanformoney/grokbot-link)
