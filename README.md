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

**Contents:** [Highlights](#highlights) · [Features & Capabilities](#features--capabilities) · [Quick Start](#30-second-quick-start) · [Architecture](#architecture) · [Webhooks & 401 Fix](#routine-webhooks-zero-401-setup) · [Baton CLI](#zero-polling-baton-cli--exit-codes) · [Security](#security-model--non-goals) · [FAQ](#faq) · [Docs & License](#documentation-plugins-skills--license)

</div>

---

## Highlights

Why developers run **`grokbot-link`** as their primary Grok Bot orchestration layer:

| Pillar | What It Delivers |
| :--- | :--- |
| **Zero Focus Stealing & Zero App Restarts** | `0` focus switches, `0` silent `Grok Bot.app` restarts, `0` `open -a` / `activate()` / `pbcopy` calls — never interrupts macOS voice dictation, IMEs, or active coding sessions. |
| **Zero Open Debug Ports & Zero Secret Reads** | `0` unauthenticated CDP ports (`127.0.0.1:9333` stays closed); a compile-time hardcoded blacklist unconditionally refuses to open `sand-secrets.json`, `Cookies`, `Local Storage`, or `*.token`. |
| **`0ms` Local Reads & `SAND_AWAY_PARK` Immunity** | Direct `.blob` / `.kblob` + `fs.watch` reads all bots, untruncated transcripts, Routines, weekly quota, and HITL approvals instantly — even when Grok Bot is background-parked or asleep. |
| **Full Local Control Plane (`node:sqlite` WAL)** | Durable `runId` state machine, SSE + `Last-Event-ID` zero-polling wakeup, scoped `Idempotency-Key` (`409` guard), 3-scope Markdown memory, untrusted event ledger, Streamable HTTP `/mcp`, zero-dep `stdio`, and opt-in OpenAI `/compat/openai/v1/*`. |
| **Production Guardrails Built In** | `0ms` weekly **Quota Guard** circuit-breaker (`75%` warn / `90%` auto-block), per-call random-nonce **Prompt-Injection Quarantine**, atomic Dropbox `.done` Early-ACK & truncation immunity, and Squirrel update **Schema Self-Healing**. |
| **Zero Runtime Dependencies (`90` Tests)** | `"dependencies": {}` on Node.js `>=22.13.0` (built-in `node:sqlite`, `node:crypto`, `node:http`, `node:test`) — zero `node-gyp` builds, sub-second `npx` startup, Apache-2.0, tested across macOS, Linux, and Windows. |

---

## Features & Capabilities

`grokbot-link` exposes **`23` client MCP tools** (`12` control-plane core tools + `11` Grok Bot-native tools), **`3` reverse Connector Hub tools**, and **`4` `grokbot://` MCP Resources**. Every tool uses strictly flat JSON Schema (zero `$ref`/`$defs`/`oneOf`/`anyOf`/`allOf`), MCP tool `annotations`, `structuredContent`, dynamic scope-filtered `tools/list`, `notifications/progress`, and `notifications/cancelled`. Full API contracts live in [`docs/API.md`](./docs/API.md).

### 1. Unified Control Plane (12 Core Tools + Multi-Protocol Gateway)

| Tool | Scope | What It Does |
| :--- | :--- | :--- |
| `grokbot_list_bots` / `grokbot_list_groups` | `read` | `0ms` bot roster + native & local virtual groups (`~/.grokbot-link/groups.json`) |
| `grokbot_send_to_bot` / `grokbot_send_to_group` | `message` | Persist-before-dispatch SQLite runs with scoped `Idempotency-Key` (`409` conflict guard) |
| `grokbot_get_run` / `grokbot_cancel_run` | `read` / `message` | Durable `runId` status & persisted `stopped` ledger (waiters settle immediately after cancel) |
| `grokbot_respond_run` | `message` / `approval` | Optimistic-locked `actionId` responses (`409` stale guard); honors HITL safety boundaries |
| `grokbot_read_history` / `grokbot_read_file` | `read` | Untruncated `.kblob` transcripts + magic-byte sniffed `file_<16hex>` attachments (`POST /v1/uploads`) |
| `grokbot_read_memory` / `grokbot_write_memory` | `read` / `memory:write` | 3-scope Markdown memory (`bot`/`group`/`team`), `journal.jsonl` undo log, `looksSecret()` blocker, 14-day delete guard |
| `grokbot_emit_event` | `event:ingest` | Monthly sharded `events-YYYY-MM.jsonl` external event ledger with `eventId` dedupe & `dryRun` |

- **MCP Resources (`4`):** `grokbot://team/bots`, `grokbot://team/groups`, `grokbot://bots/{botId}/memory`, `grokbot://groups/{groupId}/memory`.
- **Protocol Surfaces:** MCP `2025-03-26` Streamable HTTP (`/mcp`) · Zero-dep `stdio` bridge · REST `/v1/*` · SSE `Last-Event-ID` (64-lease pool) · Zero-polling `baton` CLI (`--mode any|all`, `--cwd` Git diff) · Opt-in OpenAI-compatible API (`/compat/openai/v1/*`).

### 2. Grok Bot-Native Superpowers (11 Client Tools + 3 Reverse Hub Tools + Fleet & TUI)

- **Dual-Mode X (Twitter) Search (`grokbot_search_x`):** Run `mode: "fast"` (`2–5s` direct L3 xAI `x_search` API via `XAI_API_KEY`, `$0` weekly Bot quota burn, `$2.00/day` default cap) or `mode: "deep"` (L1 cloud research Bot + untruncated Dropbox `.done` report). Every post is wrapped in a random-nonce quarantine envelope.
- **`0ms` Weekly Quota & Circuit-Breaker (`grokbot_usage`):** Instant read of `percentUsed`, `hoursUntilReset`, and `wouldRefuseSend`; automatically warns at `75%` and blocks non-critical dispatches at `90%`.
- **Sleep-Proof Routines & `Bearer crsr_` Webhooks (`grokbot_list_routines`, `grokbot_trigger_webhook`):** Lists all scheduled & webhook Routines in `0ms` even during `SAND_AWAY_PARK` and dispatches official `Bearer crsr_` Routine Webhooks with immediate `failed` transitions on outbound errors.
- **Untruncated Artifact Dropbox & Local Daemon Bridge (`grokbot_daemon_bridge`):** Exchanges unlimited-length JSON/Markdown reports and SHA-256 verified files via `local-exec-daemon` (`~/.grokbot-link/dropbox/runs/<runId>/output.json` + atomic `.done`), eliminating Early-ACK false completions and `4,000`-char chat truncation.
- **HITL Permission Inbox (`grokbot_permission_inbox`):** Aggregates pending tool approvals and choice widgets across all bots with direct `grokbot://` deep links.
- **Bot-to-Bot Trace, Lifecycle, Pages & Diagnostics (`grokbot_bot2bot_trace`, `grokbot_bot_lifecycle`, `grokbot_pages`, `grokbot_health`, `grokbot_capabilities`):** Trace `fromAgent → toAgent` handoffs, export bot templates, read Pages, and query the live L0–L5 capability matrix.
- **Reverse Custom MCP Connector Task-Hub (`/hub/mcp` — `3` tools):** `hub_claim_task`, `hub_report_progress`, and `hub_submit_result` with OAuth 2.1 PKCE and fenced `lease_generation` (`409` stale lease rejection) for true laptop-offline 24/7 workflows.
- **Declarative Fleet-as-Code & Live TUI (`fleet`, `top`):** Diff live bots/routines/webhooks against `grokbot.yaml` (`grokbot-link fleet plan` / `fleet export`) and monitor active runs, quota bars, and transport status in a zero-dep ANSI dashboard (`grokbot-link top`).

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

## Architecture

<img src="./assets/architecture.png" width="100%" alt="grokbot-link 4-column architecture diagram showing AI clients (Google Antigravity, Claude Code, OpenAI Codex, Cursor, OpenAI SDK, baton CLI), Unified Local Control Plane (MCP stdio, Streamable HTTP /mcp, REST, SSE Last-Event-ID, SQLite WAL, 3-scope Markdown memory, Weekly Quota Guard, Prompt-Injection Quarantine), Multi-Transport Auto-Router (L0 .blob/.kblob, L1 Bearer crsr_ Routine Webhooks, L2 OAuth 2.1 Connector Hub, L3 xAI x_search API, L4/L5 Opt-In Pipe-CDP & BG AX), and Grok Bot Runtime" />

`grokbot-link` decouples **control-plane state** (`GrokbotLinkService`) from **Grok Bot transport layers** so Electron Squirrel updates or Grok Bot's 10-minute background sleep (`SAND_AWAY_PARK`) never disrupt your workflows:

| Layer | Transport | Default Mode | What It Handles |
| :---: | :--- | :---: | :--- |
| **L0** | **Local `.blob` / `.kblob` Persistence + `fs.watch`** | **Active** | `0ms` read-only roster, untruncated transcripts, all Routines, weekly quota, HITL inbox, bot2bot traces, daemon telemetry. Hard-blacklists all secret files. |
| **L1** | **Official Routine Webhooks (`Bearer crsr_...`)** | **Active** | Sleep-proof cloud task dispatch with 3 return modes: **Local-Host Dropbox (`.done`)**, **Optional Public HTTPS Relay**, or **Zero-Setup L0 Sync**. |
| **L3** | **Direct xAI Official `x_search` API** | **Optional (`XAI_API_KEY`)** | `2–5s` structured X (Twitter) search via `POST https://api.grok.com/v1/responses` with `$0` Grok Bot weekly quota burn & daily USD spend cap. |
| **L2** | **Reverse Custom MCP Connector Task-Hub (`/hub/mcp`)** | **Opt-In** | OAuth 2.1 PKCE + fenced `lease_token`/`lease_generation` cloud task queue for laptop-offline 24/7 workflows. |
| **L4** | **Resilient Pipe-CDP (`fd 3/4` → `0600` Unix Socket)** | **Strict Opt-In** | Zero-TCP-port desktop stop, Bot CRUD, cloud media fetch, Pages export, and Schema Self-Healing across Squirrel updates. Never opens `:9333`. |
| **L5** | **Pure-Background i18n AX Fallback** | **Strict Opt-In** | English/Chinese pure-background accessibility fallback with code-blocked focus stealing and zero clipboard clobbering. |

Read the full architecture specification in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

---

## Routine Webhooks: Zero-401 Setup

Grok Bot's ecosystem uses **three distinct webhook protocols**. Mixing Routine Webhooks with Enterprise Inference Hooks is the #1 cause of `401 Unauthorized` errors:

| Protocol | Endpoint / Direction | Exact Auth Header | Secret Prefix | HMAC Signing? |
| :--- | :--- | :--- | :---: | :---: |
| **1. Grok Bot Routine Inbound** *(Default L1)* | `POST https://api2.cursor.sh/automations/webhook/<ID>` | **`Authorization: Bearer crsr_<key>`** | `crsr_` | **No** |
| **2. Enterprise Inference Hooks** | Grok Bot → Enterprise security gateway | `webhook-signature: v1,<base64>` | `whsec_` | Yes (Standard Webhooks) |
| **3. Cloud Agents Outbound** | Grok Build → Your listener (`statusChange`) | `X-Webhook-Signature: sha256=<hex>` | Shared secret | Yes (Hex HMAC) |

In **Grok Bot** → Routine → **Webhook**, copy **POST to** and **Key**, then run:

```bash
grokbot-link webhook add x-scout \
  --url "https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>" \
  --key "crsr_<YOUR_KEY>" \
  --bot "X-Scout"
```

For **untruncated `>4,000`-char reports** and **100% immunity to Early-ACK bubbles**, paste the Routine Dropbox protocol (`output.json` + atomic `.done` sentinel) from [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md).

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

`grokbot-link` enforces defense-in-depth invariants in code (full threat model in [`docs/SECURITY.md`](./docs/SECURITY.md)):

- **Zero Credential Extraction:** Compile-time hardcoded blacklist unconditionally blocks reading `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `box-secrets-push-state.v1.json`, `local-exec-daemon-credential.json`, `local-exec-daemon-connection.json`, and `*.token`.
- **Zero Open CDP Debug Ports:** `0` debug ports open by default; `doctor` flags leftover `:9333` exposure from external tools.
- **Zero Focus Stealing:** Code-blocked `open -a`, `bring_to_front`, `Application.activate()`, foreground GUI injection, and clipboard clobbering.
- **Hardened Local HTTP / MCP:** Loopback-only (`127.0.0.1`), `Host`/`Origin` DNS-rebinding guards, `0600` `scrypt` (`N=16384,r=8,p=1`) scoped tokens (`gb_live_*`) verified with `timingSafeEqual`, SSRF-blocking `POST /v1/uploads`, random-nonce Prompt-Injection Quarantine, and metadata-only redacted `api-audit.jsonl`.

---

## FAQ

### Does Grok Bot have an official API or MCP server?
Grok Bot does not ship a general-purpose local REST API or inbound MCP server out of the box — it officially provides **Routine Webhooks** (`POST https://api2.cursor.sh/automations/webhook/<id>` with `Authorization: Bearer crsr_<key>`) and **Custom MCP Connectors**, while xAI separately offers the **Responses API (`x_search`)** at `https://api.grok.com/v1/responses`. **`grokbot-link`** layers an open-source (Apache-2.0), zero-dependency local **Grok Bot MCP server** (`stdio` + Streamable HTTP `/mcp`), CLI, REST + SSE control plane, and opt-in OpenAI-compatible API (`/compat/openai/v1/*`) on top of those official interfaces plus `0ms` read-only local `.blob`/`.kblob` caches.

### How to connect Grok Bot to Claude Code, Codex, Cursor, or Antigravity?
Install Node.js `>=22.13.0`, verify local readiness with `npx -y grokbot-link doctor`, and register the MCP server in one command:
- **Google Antigravity:** `agy mcp add grokbot-link -- npx -y grokbot-link mcp`
- **Claude Code:** `claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp`
- **OpenAI Codex:** `codex mcp add grokbot-link -- npx -y grokbot-link mcp` (or `npx -y grokbot-link init --client codex` to also set `tool_timeout_sec = 900`)
- **Cursor / VS Code:** `npx -y grokbot-link init --client cursor` (or point Streamable HTTP to `http://127.0.0.1:17840/mcp` with `grokbot-link serve`). You can also paste `https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md` into any coding agent to automate setup.

### How to search X / Twitter using Grok Bot MCP?
Call **`grokbot_search_x`** (or `grokbot-link search-x "<query>"`):
- **`mode: "fast"` (L3 Direct xAI API):** Set `XAI_API_KEY` for `2–5s` structured X posts with citations and handle/date filters via `POST https://api.grok.com/v1/responses`, consuming `$0` of your Grok Bot weekly quota (protected by a configurable `$2.00/day` spend cap).
- **`mode: "deep"` (L1 Cloud Bot + Dropbox):** Dispatches a multi-step research Grok Bot via official `Bearer crsr_` Routine Webhook and returns an untruncated `.done` artifact immune to Early-ACK interruptions.
- **`mode: "auto"`:** Uses L3 when `XAI_API_KEY` is present and falls back cleanly to L1. Every returned post is sanitized and wrapped in a per-call random-nonce prompt-injection quarantine envelope.

### Why does Grok Bot Routine Webhook return 401 Unauthorized?
Grok Bot Routine Webhooks (`POST https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>`) authenticate strictly with a **static Bearer token (`Authorization: Bearer crsr_<key>`)** and use **no HMAC signature**. A `401 Unauthorized` error usually means a client sent **`whsec_` Standard Webhooks HMAC** headers (`webhook-signature: v1,<base64>`), which belong to **Grok Bot Enterprise Inference Hooks** rather than Routine triggers. `grokbot-link` defaults to `authMode: "bearer"` and flags mistaken `whsec_` configs in `grokbot-link doctor`. See [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md).

### Can I migrate from another Grok Bot bridge or MCP server?
Yes. If you are switching from `grokbot-bridge`, `grok-bot-mcp`, `grokbot-mcp-bridge`, `call-grokbot`, or legacy `grokbot-mcp`, see [`docs/MIGRATION.md`](./docs/MIGRATION.md) for side-by-side command mappings, MCP tool equivalents, and step-by-step cutover notes (including safely closing any leftover `:9333` CDP port).

### Is `grokbot-link` safe? Does it read `sand-secrets.json` or steal window focus?
Yes — safety is enforced in code and verified by automated security tests (`test/security-seo-audit.test.ts`). `grokbot-link` enforces a compile-time secret-file blacklist that unconditionally refuses to open `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `box-secrets-push-state.v1.json`, `local-exec-daemon-credential.json`, `local-exec-daemon-connection.json`, or `*.token`. It opens **`0` CDP debug ports** by default, **never steals macOS/Windows window focus** or restarts `Grok Bot.app`, secures local HTTP/MCP with `scrypt` scoped Bearer tokens and DNS-rebinding guards, blocks SSRF on uploads, and quarantines untrusted X/web replies with per-call random nonces. See [`docs/SECURITY.md`](./docs/SECURITY.md).

---

## Documentation, Plugins, Skills & License

- **Languages:** **English** · [简体中文 (`README.zh-CN.md`)](./README.zh-CN.md)
- **Client Plugins & Skills:** [Antigravity Skill](./plugins/antigravity/SKILL.md) · [Claude Code Plugin](./plugins/claude-code) · [OpenAI Codex Plugin](./plugins/codex) · [Cursor MCP Config](./plugins/cursor/mcp.json)
- **Technical Reference & Guides:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`docs/API.md`](./docs/API.md) · [`docs/CLI.md`](./docs/CLI.md) · [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md) · [`docs/SECURITY.md`](./docs/SECURITY.md) · [`docs/MIGRATION.md`](./docs/MIGRATION.md)
- **AI Discovery:** [`llms.txt`](./llms.txt) · [`llms-install.md`](./llms-install.md) · [`server.json`](./server.json)
- **Project & Governance:** [`CHANGELOG.md`](./CHANGELOG.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`NOTICE`](./NOTICE)
- **GitHub Topics:** `grokbot` · `grok-bot` · `grok-bot-mcp` · `mcp` · `mcp-server` · `model-context-protocol` · `claude-code` · `codex` · `cursor` · `antigravity` · `xai` · `x-search` · `ai-agents` · `cli` · `typescript` · `zero-dependency` · `grok` · `agent-orchestration` · `openai-compatible` · `webhook`
- **License:** [Apache-2.0](./LICENSE) ([`NOTICE`](./NOTICE)) © 2026 [euanformoney](https://github.com/euanformoney/grokbot-link)
