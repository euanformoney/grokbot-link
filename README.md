<div align="center">

# grokbot-link — Grok Bot CLI & MCP Control Plane

**grokbot-link** is an open-source, zero-dependency CLI and Model Context Protocol (MCP) control plane for Grok Bot. It connects Google Antigravity, Claude Code, OpenAI Codex, Cursor, and VS Code to Grok Bot via a unified local control plane and L0–L5 multi-transport auto-router with `0ms` local `.kblob` reads, `0` open CDP debug ports, `0` app restarts, `0` window focus steals, and full immunity to `SAND_AWAY_PARK` background sleep.

[![npm version](https://img.shields.io/npm/v/grokbot-link?color=7C5CFF&label=npm&style=flat-square)](https://www.npmjs.com/package/grokbot-link)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981?style=flat-square)](./LICENSE)
[![Node.js >=22.13](https://img.shields.io/badge/Node.js-%3E%3D22.13.0-22D3EE?style=flat-square)](https://nodejs.org)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-818CF8?style=flat-square)](./server.json)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-0-34D399?style=flat-square)](https://github.com/euanformoney/grokbot-link)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Linux%20%7C%20Windows-64748B?style=flat-square)](#30-second-quick-start)

[Quick Start](#30-second-quick-start) · [Why `grokbot-link`](#why-grokbot-link-over-existing-grok-bot-bridges) · [How It Works](#how-it-works) · [Webhooks & 401 Fix](#step-0-routine-webhook-setup-without-401-headaches) · [Capabilities](#capabilities-overview) · [Baton CLI](#zero-polling-baton-cli--exit-codes) · [Security](#security-model--non-goals) · [FAQ](#faq--common-questions)

<br />

<img src="./assets/demo.svg" width="100%" alt="grokbot-link animated 3-column Grok Bot MCP control plane demo: Antigravity and Claude Code race X-Scout and Researcher using 0ms .kblob cache, Quota Guard, Bearer crsr_ Routine Webhook, Dropbox .done artifact, shared MEMORY.md, and zero window focus stealing" />

</div>

---

## Why `grokbot-link` Over Existing Grok Bot Bridges?

Every earlier Grok Bot bridge locked itself into a single fragile transport: opening an unauthenticated `127.0.0.1:9333` CDP port, killing and foregrounding `Grok Bot.app`, polling OS accessibility trees, scraping undocumented RPCs, or requiring cloud infrastructure just to send one prompt.

**`grokbot-link` eliminates those trade-offs** by pairing a **DS-Bot-grade local Control Plane** (SQLite WAL `runId` ledger, SSE + `Last-Event-ID`, idempotency, 3-scope memory, event ledger, Quota Guard) with a **Multi-Transport Auto-Router (L0–L5)**.

| Benchmark / Capability | **`grokbot-link`** | `grokbot-bridge` *(CDP `9333`)* | `grok-bot-mcp` *(JXA / UIA)* | `grokbot-mcp-bridge` / `codex-grok-task-bridge` *(Cloud)* | `call-grokbot` *(Undocumented RPC)* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero App Restarts** | ✅ **`0` restarts** | ❌ Kills & relaunches app | ⚠️ Relaunches on Win / BG mode | ✅ Cloud-only | ✅ Headless |
| **Zero Open CDP Debug Ports** | ✅ **`0` open TCP ports** | ❌ Unauthenticated `127.0.0.1:9333` | ✅ No CDP port | ✅ No CDP port | ✅ No CDP port |
| **Zero Window Focus Stealing** | ✅ **`0` focus steals** | ❌ `open -a` steals focus | ⚠️ `activate()` + `Cmd+V` fallback | ✅ Cloud-only | ✅ Headless |
| **Zero Secret / `sand-secrets.json` Reads** | ✅ **Hard-blacklisted** | ✅ Uses live Electron session | ✅ Accessibility tree only | ✅ Official webhooks / OAuth | ⚠️ Private RPC session |
| **Survives `SAND_AWAY_PARK` (10m Sleep)** | ✅ **`100%` immune** *(L0 + L1/L3)* | ❌ Routines / CRUD fail | ⚠️ Requires anti-sleep flags | ✅ 24/7 cloud | ✅ Cloud RPC |
| **Local Read Latency** | ✅ **`0ms`** *(direct `.kblob`)* | ❌ 6-WS CDP probe per call | ❌ 2s OS AX tree walk | ⚠️ Remote DB round-trip | ⚠️ Remote RPC round-trip |
| **Control Plane Primitives** | ✅ **12 DS-Bot-parity tools** *(SQLite `runId`, SSE, `baton` race, 3-scope memory, events, `fileRef`)* | ❌ Stateless, Stop loses trace | ❌ Stateless, global serial queue | ⚠️ Run queue only; needs Fly.io or CF Workers | ❌ 4 basic tools only |
| **Grok Bot Superpowers** | ✅ **Dual-mode X search, 0ms Quota Guard, Routines, Dropbox, HITL inbox** | ⚠️ Usage & files; Routine edits burn LLM quota | ⚠️ Usage & choice clicks only | ❌ Single webhook / pull queue | ❌ Chat send/check only |
| **Clients & Zero-Friction DX** | ✅ **Antigravity + Claude Code + Codex + Cursor + `llms-install.md` + `llms.txt`** | ⚠️ stdio + SKILL | ✅ Great DX; no HTTP/Antigravity | ⚠️ Remote MCP + cloud ops | ✅ Multi-client; no HTTP/SSE |

---

## 30-Second Quick Start

> **Using an AI coding agent?** Skip manual config completely — paste this one sentence into Google Antigravity, Claude Code, OpenAI Codex, or Cursor:
>
> ```text
> Read https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md and set up grokbot-link for me.
> ```
>
> Machine-readable index for LLM crawlers and agents: [`llms.txt`](./llms.txt) · [`llms-install.md`](./llms-install.md) · [`server.json`](./server.json)

**Prerequisite:** Node.js `>=22.13.0` (`"dependencies": {}` — zero external runtime packages, no native C++ compilation).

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

</details>

<details>
<summary><strong>OpenAI Codex</strong></summary>

```bash
codex mcp add grokbot-link -- npx -y grokbot-link mcp
# Or auto-merge (also sets tool_timeout_sec = 900):
npx -y grokbot-link init --client codex
```

</details>

<details>
<summary><strong>Cursor & VS Code (stdio or Streamable HTTP)</strong></summary>

[![Install in Cursor](https://img.shields.io/badge/Cursor-Install%20grokbot--link%20MCP-7C5CFF?style=flat-square)](cursor://anysphere.cursor-deeplink/mcp/install?name=grokbot-link&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsImdyb2tib3QtbGluayIsIm1jcCJdfQ==)

```bash
npx -y grokbot-link init --client cursor
```

For **Streamable HTTP** (`MCP 2025-03-26`), start the persistent local daemon (`grokbot-link serve`) and point any Streamable HTTP MCP client to `http://127.0.0.1:17840/mcp` with a scoped Bearer token from `~/.grokbot-link/cli-token.txt` (minted by `grokbot-link init` or `grokbot-link token create`, or passed via `GROKBOT_LINK_TOKEN`; `~/.grokbot-link/api-tokens.json` stores `scrypt` hashes only).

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

<img src="./assets/architecture.png" width="100%" alt="grokbot-link 4-column architecture diagram showing AI clients, Unified Local Control Plane (MCP stdio, Streamable HTTP, SSE, SQLite WAL, 3-scope memory, Quota Guard, Prompt-Injection Quarantine), Multi-Transport Auto-Router (L0-L5), and Grok Bot Runtime" />

`grokbot-link` separates **control-plane state** from **Grok Bot transport layers** so an Electron update or 10-minute background sleep (`SAND_AWAY_PARK`) never bricks your workflow:

| Layer | Transport | Availability | What It Handles |
| :---: | :--- | :---: | :--- |
| **L0** | **Local `.kblob` / `.blob` Persistence + `fs.watch`** | **v0.1.0** | `0ms` read-only roster, untruncated transcripts, all Routines, weekly quota, HITL inbox, bot2bot traces, daemon telemetry. Hard-blacklists all secret files. |
| **L1** | **Official Routine Webhooks (`Bearer crsr_...`)** | **v0.1.0** | Sleep-proof cloud task dispatch with 3 honest return modes: **Local-Host Dropbox (`.done`)**, **Optional Public HTTPS Relay**, or **Zero-Setup L0 Sync**. |
| **L3** | **Direct xAI Official `x_search` API** | **v0.1.0** | Optional `2–5s` structured X (Twitter) search via `POST https://api.grok.com/v1/responses` (`XAI_API_KEY`) with `$0` Grok Bot weekly quota burn & daily USD cap. |
| **L4** | **Opt-In Resilient Pipe-CDP (`fd 3/4` → `0600` Unix Socket)** | *M3 (v1.1)* | Zero-TCP-port desktop stop, Bot CRUD, Routine mutations, cloud media fetch, Pages export, and Schema Self-Healing across Squirrel updates. |
| **L5** | **Emergency Pure-Background i18n AX Fallback** | *M3 (v1.1)* | English/Chinese pure-background accessibility fallback with hard-blocked focus stealing and zero clipboard clobbering. |
| **L2** | **Reverse Custom MCP Connector Task-Hub (`/hub/mcp`)** | *M4 (v1.2)* | OAuth 2.1 PKCE + fenced `lease_token`/`lease_generation` cloud task queue for true laptop-offline 24/7 workflows. |

Read the full technical specification in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

---

## Step 0: Routine Webhook Setup Without `401` Headaches

Grok Bot's ecosystem has **three distinct webhook protocols**. Confusing Routine Webhooks with Enterprise Inference Hooks is the #1 cause of `401 Unauthorized` errors:

| Protocol | Endpoint / Direction | Auth Header | Secret Prefix | HMAC Signing? |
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

### 1. Unified Control Plane (12 DS-Bot-Parity MCP Tools + 4 Resources)
All schemas are strictly flat JSON Schema (zero `$ref`/`$defs`/`oneOf`) with MCP tool `annotations`, `structuredContent`, `notifications/progress`, and `notifications/cancelled`:

| Tool | Scope | Purpose |
| :--- | :--- | :--- |
| `grokbot_list_bots` / `grokbot_list_groups` | `read` | `0ms` bot roster + native/virtual groups (`~/.grokbot-link/groups.json`) |
| `grokbot_send_to_bot` / `grokbot_send_to_group` | `message` | Persist-before-dispatch SQLite runs with scoped `Idempotency-Key` (`409` conflict guard) |
| `grokbot_get_run` / `grokbot_cancel_run` | `read` / `message` | Durable `runId` status & persisted `stopped` ledger (waiters never hang after cancel) |
| `grokbot_respond_run` | `message` / `approval` | Optimistic-locked `actionId` responses (`409` stale guard); honors HITL safety boundaries |
| `grokbot_read_history` / `grokbot_read_file` | `read` | Untruncated `.kblob` transcripts + magic-byte sniffed `file_<16hex>` attachments |
| `grokbot_read_memory` / `grokbot_write_memory` | `read` / `memory:write` | 3-scope Markdown memory (`bot`/`group`/`team`), `journal.jsonl`, `looksSecret()`, 14-day delete guard |
| `grokbot_emit_event` | `event:ingest` | Monthly sharded `events-YYYY-MM.jsonl` external event ledger with dedupe & `dryRun` |

**MCP Resources:** `grokbot://team/bots`, `grokbot://team/groups`, `grokbot://bots/{botId}/memory`, `grokbot://groups/{groupId}/memory`.

### 2. Grok Bot-Native Superpowers
- **`grokbot_search_x`** — Dual-mode X (Twitter) research: `mode: "fast"` (`2–5s` direct L3 xAI API, `$0` weekly Bot quota) or `mode: "deep"` (L1 Bot + Dropbox).
- **`grokbot_usage`** — `0ms` weekly plan utilization (`percentUsed`, `hoursUntilReset`, `wouldRefuseSend`) backed by **Quota Guard** (`75%` warn / `90%` auto-block).
- **`grokbot_list_routines` & `grokbot_trigger_webhook`** — Sleep-proof listing of all Routines during `SAND_AWAY_PARK` + official `Bearer crsr_` dispatch with immediate failure transitions.
- **`grokbot_permission_inbox`** — Zero-polling aggregator of pending human approvals and choice widgets with `grokbot://` deep links.
- **`grokbot_daemon_bridge` & `grokbot_bot2bot_trace` & `grokbot_bot_lifecycle`** — Inspect `local-exec-daemon` Dropbox artifacts, trace `fromAgent` → `toAgent` handoffs, and export bot templates.

### 3. Production Guardrails Built In
- **Weekly Quota Circuit-Breaker:** Checks `weekly-usage.cache` in `0ms` before dispatch and caps daily L3 `x_search` spend (default `$2.00/day`).
- **Prompt-Injection Quarantine Envelopes:** Strips Unicode bidi/zero-width characters and wraps external X/web replies in per-call random-nonce delimiters (`<<<UNTRUSTED_GROKBOT_DATA_<nonce>>>>`) with heuristic `securityFlags[]`.
- **Early-ACK & Truncation Immunity:** Waits for atomic Dropbox `.done` sentinels or single-use callbacks instead of fragile chat settle timers.

---

## Zero-Polling `baton` CLI & Exit Codes

Race multiple Grok Bots in parallel over SSE (`Last-Event-ID`, zero busy polling) and verify real repository changes with automatic Git diff ground truth:

```bash
R1=$(grokbot-link baton send --bot X-Scout --cwd . --text "Analyze $NVDA sentiment on X" --json | jq -r .runId)
R2=$(grokbot-link baton send --bot Researcher --cwd . --text "Cross-check Q4 filings" --json | jq -r .runId)
grokbot-link baton wait "$R1" "$R2" --mode any --cwd .
```

Short CLI alias: `gblink` (e.g., `gblink doctor`, `gblink bots`, `gblink usage`, `gblink top`, `gblink fleet plan`, `gblink baton wait ...`).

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

## FAQ / Common Questions

### Does Grok Bot have an official API or MCP server?
Grok Bot does not ship a general-purpose local REST API or inbound MCP server out of the box — it officially provides **Routine Webhooks** (`POST https://api2.cursor.sh/automations/webhook/<id>` with `Authorization: Bearer crsr_<key>`) and **Custom MCP Connectors**, while xAI separately offers the **Responses API (`x_search`)** at `https://api.grok.com/v1/responses`. **`grokbot-link`** bridges that gap safely by combining `0ms` local `.kblob` persistence reads, official `Bearer crsr_` Routine Webhooks + Dropbox delivery, and optional direct xAI `x_search` behind a single local MCP server (`stdio` + Streamable HTTP `/mcp`) and CLI.

### How do I connect Grok Bot to Google Antigravity, Claude Code, Codex, or Cursor?
Install Node.js `>=22.13.0`, run `npx -y grokbot-link doctor`, and register the MCP server in one command:
- **Google Antigravity:** `agy mcp add grokbot-link -- npx -y grokbot-link mcp`
- **Claude Code:** `claude mcp add grokbot-link -- npx -y grokbot-link mcp`
- **OpenAI Codex:** `codex mcp add grokbot-link -- npx -y grokbot-link mcp`
- **Cursor / Auto-merge:** `npx -y grokbot-link init --client cursor` (or paste `llms-install.md` directly into your agent).

### How is `grokbot-link` different from `grokbot-bridge`, `grok-bot-mcp`, and `call-grokbot`?
- Versus **`grokbot-bridge`**: `grokbot-link` requires **`0` app restarts**, **`0` open CDP debug ports** (no unauthenticated `127.0.0.1:9333`), **`0` focus steals**, survives Grok Bot's 10-minute `SAND_AWAY_PARK` background sleep, and adds a durable SQLite `runId`/SSE/memory/event control plane.
- Versus **`grok-bot-mcp`**: `grokbot-link` delivers `0ms` local `.kblob` reads (no 2s UI polling), never calls `activate()` or `Cmd+V` clipboard paste, supports parallel multi-bot racing (`baton wait --mode any`), Routine Webhooks, Dropbox artifacts, and Streamable HTTP `/mcp`.
- Versus **`call-grokbot`**: `grokbot-link` never depends on undocumented private backend RPCs and exposes 12 DS-Bot-parity control-plane tools plus X search, weekly Quota Guard, 3-scope memory, and HITL approval inbox.

### How do I search X (Twitter) from Claude Code or Antigravity using Grok Bot?
Call the built-in **`grokbot_search_x`** MCP tool (or `grokbot-link search-x "<query>"`):
- Set **`XAI_API_KEY`** for **`mode: "fast"`** (`2–5s` structured X posts with citations and handle/date filters via `https://api.grok.com/v1/responses`, burning `$0` of your Grok Bot weekly quota, protected by a daily spend cap).
- Use **`mode: "deep"`** to dispatch a multi-step research Bot via L1 Routine Webhook + untruncated Dropbox `.done` delivery.
- Every returned post is automatically sanitized and wrapped in a random-nonce prompt-injection quarantine envelope.

### Why does my Grok Bot Routine Webhook return `401 Unauthorized`?
Grok Bot Routine Webhooks (`https://api2.cursor.sh/automations/webhook/<id>`) authenticate strictly with a **static Bearer token (`Authorization: Bearer crsr_<key>`)** and use **no HMAC signature**. A `401 Unauthorized` usually happens when a client mistakenly applies the **`whsec_` Standard Webhooks HMAC** format (`webhook-signature: v1,...`), which belongs to Grok Bot Enterprise Inference Hooks — not Routine triggers. `grokbot-link` defaults to `authMode: "bearer"` so Routine triggers work on the first try. See [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md).

### Is `grokbot-link` safe? Does it read `sand-secrets.json` or steal window focus?
Yes — safety is enforced in code, not just docs. `grokbot-link` has a **hardcoded secret-file blacklist** that unconditionally refuses to open `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `local-exec-daemon-credential.json`, or `*.token`. It opens **`0` CDP debug ports** by default, **never steals macOS/Windows window focus** or restarts `Grok Bot.app`, secures local HTTP/MCP with `scrypt` scoped Bearer tokens and DNS-rebinding guards, blocks SSRF on uploads, and quarantines untrusted X/web replies with per-call random nonces. See [`docs/SECURITY.md`](./docs/SECURITY.md).

---

## Documentation, Plugins, Skills & License

- **Client Plugins & Skills:** [Antigravity Skill](./plugins/antigravity/SKILL.md) · [Claude Code Plugin](./plugins/claude-code) · [OpenAI Codex Plugin](./plugins/codex) · [Cursor MCP Config](./plugins/cursor/mcp.json)
- **Technical Reference & Guides:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`docs/API.md`](./docs/API.md) · [`docs/CLI.md`](./docs/CLI.md) · [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md) · [`docs/SECURITY.md`](./docs/SECURITY.md) · [`docs/MIGRATION.md`](./docs/MIGRATION.md)
- **AI Discovery:** [`llms.txt`](./llms.txt) · [`llms-install.md`](./llms-install.md) · [`server.json`](./server.json)
- **Project & Governance:** [`CHANGELOG.md`](./CHANGELOG.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`NOTICE`](./NOTICE)
- **Topics:** `grokbot` · `grok-bot` · `grok-bot-mcp` · `mcp-server` · `model-context-protocol` · `claude-code` · `codex` · `cursor` · `antigravity` · `xai` · `x-search` · `ai-agents`
- **License:** [Apache-2.0](./LICENSE) ([`NOTICE`](./NOTICE)) © 2026 [euanformoney](https://github.com/euanformoney/grokbot-link)
