# Architecture Deep-Dive (`grokbot-link`)

`grokbot-link` decouples **agent orchestration** from **Grok Bot transport mechanics** by splitting the system into two clean layers:
1. A **Unified Local Control Plane** (1:1 DS-Bot control-plane parity built on Node.js 22.13+ built-ins with zero external runtime dependencies).
2. A **Multi-Transport Auto-Router (L0–L5)** that picks the fastest, safest, sleep-proof transport for every operation.

---

## 1. System Topology

```mermaid
flowchart TD
    Clients["AI Clients: Antigravity / Claude Code / Codex / Cursor / baton CLI"]

    subgraph CP["Unified Local Control Plane (127.0.0.1:17840)"]
        Surface["Protocol Surfaces: REST /v1/* | SSE Last-Event-ID | Streamable HTTP /mcp | Zero-Dep stdio"]
        Core["Shared Service Core: scrypt Scoped Auth | SQLite WAL Run Ledger | Idempotency | 3-Scope Memory | Event Ledger | Staged fileRef"]
        Guard["Guardrails: Weekly Quota Circuit-Breaker | Prompt-Injection Quarantine | Virtual Group Orchestrator"]
    end

    Router["Multi-Transport Auto-Router & Live Capability Matrix"]

    L0["L0 Local Persistence (.kblob / .blob + fs.watch) | 0ms Read · Sleep-Proof"]
    L1["L1 Official Routine Webhooks (Bearer crsr_...) | Dropbox / HTTPS Relay / Sync"]
    L2["L2 Reverse Connector Task-Hub (/hub/mcp + OAuth 2.1 PKCE) | Roadmap M4"]
    L3["L3 Direct xAI x_search API (api.grok.com/v1/responses) | 2-5s Fast X Search"]
    L4["L4 Opt-In Pipe-CDP (fd 3/4 -> 0600 Unix Socket) | Roadmap M3"]
    L5["L5 Emergency Pure-BG i18n AX Fallback (Zero Focus) | Roadmap M3"]

    Clients --> Surface --> Core --> Guard --> Router
    Router --> L0
    Router --> L1
    Router --> L2
    Router --> L3
    Router --> L4
    Router --> L5
```

---

## 2. Unified Local Control Plane (Shared Service Core)

Every client interface — REST `/v1/*`, SSE `/v1/runs/:runId/events`, Streamable HTTP `/mcp` (`2025-03-26`), zero-dependency `stdio` bridge, and the `baton` CLI — delegates to a single shared `GrokbotLinkService`. There is zero duplicated business logic across transports.

### 2.1 SQLite WAL Run State Machine (`node:sqlite`)
- **Persist-Before-Dispatch:** Before any outbound webhook or transport call executes, `db.ts` atomically writes the `runs` record, scoped `idempotency_keys` (`JSON.stringify([tokenId, targetKind, targetId, key])` — avoiding `node:sqlite` NUL-byte truncation — paired with a SHA-256 payload fingerprint), and initial input payload in a single SQLite WAL transaction.
- **Deterministic States:** `queued` → `running` → `waiting_human` | `completed` | `stopped` | `failed` | `needs_verification`.
- **Conflict Safety:** Reusing an `Idempotency-Key` with the exact same payload replays the original `Run`; reusing it with a mutated payload returns `409 api/idempotency-conflict`.
- **Cancellation Ledger:** `grokbot_cancel_run` records `stopped` (`api/cancelled`) durably in SQLite so current and future `baton wait` callers settle immediately — solving Grok Bot's native `Stop` trace loss.
- **Honest Crash Recovery:** On daemon startup, non-terminal runs are reconciled against local `.kblob` transcripts and `send-journal` (`completed`, `needs_verification`, or `stopped` with `api/host-restarted`).

### 2.2 Zero-Polling SSE Event Bus & `baton` Racing
- `GET /v1/runs/:runId/events` maintains a 400-event per-run ring buffer (30s terminal retention) and `GET /v1/events/stream` maintains a 500-event global buffer.
- Supports `Last-Event-ID` lossless replay, `20s` `: keepalive` heartbeats, and a shared 64-slot SSE lease pool (`429` checked only after auth and input validation).
- `grokbot-link baton wait <runId...> --mode any|all --cwd <repo>` uses `Promise.race` with a shared `AbortController` to cancel losing SSE streams immediately on `--mode any`, returns deterministic exit codes (`0` completed, `2` waiting_human, `3` failed/stopped/quota-blocked, `124` timed_out, `1` usage/auth error), and computes real Git diff ground truth (`headBefore/headAfter`, `newCommits`, `newlyChangedEntries`, `diffStat`).

### 2.3 3-Scope Markdown Memory & Untrusted Event Ledger
- **Memory (`src/control-plane/memory.ts`):** Scoped to `bot` (`8k`), `group` (`12k`), and `team` (`4k`) plus `[[topic]].md` (`<=16k`, max `40` topics, `<=300` chars/entry). Deterministic `mem_<16hex>` IDs, reversible `journal.jsonl`, `looksSecret()` blocker, 14-day delete-readd guard (`>=0.8` token containment), and frozen session-start snapshots that preserve LLM prompt-cache prefixes.
- **Event Ledger (`src/control-plane/event-ledger.ts`):** Monthly sharded `events-YYYY-MM.jsonl` (private bots isolated into `events-priv-<botId>-YYYY-MM.jsonl`), `(tokenId, book, source, eventId)` deduplication, `dryRun: true`, and mandatory `trust: "external_untrusted"`.

### 2.4 Flat MCP Schemas & Staged `fileRef`
- All MCP tool `inputSchema` objects are strictly flat JSON Schema (`type: "object"`, `additionalProperties: false`, zero `$ref`/`$defs`/`oneOf`/`anyOf`/`allOf`/`const`) for 100% compatibility across Claude, Gemini, GPT, and Codex.
- Every tool emits both human-readable `content` and strongly typed `structuredContent`, declares MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and honors `notifications/progress` and `notifications/cancelled`.
- `POST /v1/uploads` stages binary/base64 files (`32 MiB`/file, SSRF-blocking remote URLs) into a 4,000-entry `file_<16hex>` ring registry with magic-byte MIME detection and per-call authorization re-checks.

---

## 3. Multi-Transport Auto-Router (L0–L5)

| Layer | Transport | Release | Latency & Sleep Behavior | Best For |
| :---: | :--- | :---: | :--- | :--- |
| **L0** | Local `.kblob` / `.blob` Persistence + `fs.watch` | **v0.1.0 (M0)** | **0ms read · 100% immune to `SAND_AWAY_PARK`** | Roster, transcripts, all Routines, weekly quota, HITL inbox, bot2bot traces, runtime telemetry |
| **L1** | Official Routine Webhooks (`Bearer crsr_...`) + 3 Return Modes | **v0.1.0 (M1–M2)** | **Cloud 24/7 · 100% immune to `SAND_AWAY_PARK`** | Sending structured tasks, untruncated Dropbox artifacts (`.done` sentinel), zero focus stealing |
| **L3** | Direct xAI Official Responses API (`x_search`) | **v0.1.0 (M2)** | **2–5s · Zero Grok Bot weekly quota burn** | Fast structured X/Twitter search with citations, handle filters, and daily USD spend cap |
| **L4** | Opt-In Resilient Pipe-CDP (`fd 3/4` → `0600` Unix Socket) | **v1.1 (M3)** | **Zero TCP port · Schema Self-Healing** | Live desktop Stop, Bot CRUD, Routine mutations, cloud media download, Pages export |
| **L5** | Emergency Pure-Background i18n AX Fallback | **v1.1 (M3)** | **Zero focus · Zero clipboard clobber** | Last-resort local Bot creation/sending when webhooks are not configured |
| **L2** | Reverse Custom MCP Connector Task-Hub (`/hub/mcp`) | **v1.2 (M4)** | **OAuth 2.1 PKCE + Fenced Leases · 24/7 offline** | Cloud sandbox bots actively claiming tasks and streaming progress while laptop is off |

### Routing Decision Policy
1. **Read operations** (`list_bots`, `read_history`, `usage`, `list_routines`, `permission_inbox`, `bot2bot_trace`) always route to **L0** (`0ms`, zero app restarts, zero focus impact).
2. **Pre-flight Quota Guard** checks L0 `weekly-usage.cache` in `0ms` before any paid dispatch (warns at `75%`, blocks non-critical sends at `90%` or `wouldRefuseSend: true`).
3. **X Search (`grokbot_search_x`)** routes `mode: "fast"` / `"auto"` to **L3** when `XAI_API_KEY` is configured, and falls back (or runs `mode: "deep"`) via **L1** cloud Bot + Dropbox.
4. **Task Dispatch (`grokbot_send_to_bot`, `grokbot_trigger_webhook`)** routes to **L1** (`Bearer crsr_` Routine Webhook) with Dropbox `.done` watching, optional HTTPS callback relay, or L0 `fs.watch` transcript sync.

---

## 4. Phased Roadmap (M0 → M5)

- **M0–M2 (`v0.1.0` — Current Release):** Zero-dependency TS/ESM core, `node:sqlite` WAL control plane, L0 `.kblob`/`.blob` + `fs.watch`, L1 Official `Bearer crsr_` Routine Webhooks + Local Dropbox (`.done`) + Optional HTTPS Relay, L3 Direct xAI `x_search`, all 12 DS-Bot-parity MCP tools + Grok Bot-native tools, `baton` zero-polling racing + Git diff proof, Quota Guard, Prompt-Injection Quarantine, `doctor`, `init`, `llms.txt`, `llms-install.md`, and `server.json`.
- **M3 (`v1.1` — Enterprise Hardening & Opt-In L4/L5):** Opt-in `/compat/openai/v1/*` OpenAI-compatible API, secondary webhook auth modes (`standard-webhooks` `whsec_` & `hmac-hex`), multi-round `group_goal` orchestration, deep SSE backpressure & live token revocation teardown, JSON Schema output auto-repair, Schema Self-Healing against Squirrel app updates, strict Opt-In Pipe-CDP (`0600` Unix socket), and i18n pure-background AX fallback.
- **M4 (`v1.2` — Cloud Connector Task-Hub):** Reverse Streamable HTTP `/hub/mcp` with OAuth 2.1 PKCE and fenced `lease_token` / `lease_generation` concurrency control for true laptop-offline 24/7 workflows.
- **M5 (`v2.0` — Fleet-as-Code & Live TUI):** Declarative `grokbot.yaml` (`plan`/`apply` with `botTemplateJsonShareV1`), zero-dependency ANSI telemetry waterfall `grokbot-link top`, and optional Claude Code Channels integration.
