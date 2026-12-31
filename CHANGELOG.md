# Changelog

All notable changes to **`grokbot-link`** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Licensed under **Apache-2.0**.

---

## [Unreleased]

- Future releases will be tracked here.

---

## [0.1.0] - 2026-12-31

Initial public open-source release (**Apache-2.0**) of **`grokbot-link`** (`gblink`) — the zero-dependency, zero-focus-stealing CLI and Model Context Protocol (MCP) control plane for Grok Bot.

### Added

#### Unified Local Control Plane (Zero Runtime Dependencies, Node.js `>=22.13.0`)
- **Shared `GrokbotLinkService` & Loopback HTTP Server (`127.0.0.1:17840`):** Single service core powering REST `/v1/*`, SSE, Streamable HTTP `/mcp` (`2025-03-26`), ultra-thin zero-dependency `stdio` bridge, opt-in OpenAI-compatible `/compat/openai/v1/*`, and atomic `0600` `~/.grokbot-link/api-endpoint.json` discovery.
- **SQLite WAL Durable Run State Machine (`node:sqlite`):** Persist-Before-Dispatch run lifecycle (`queued` → `running` → `waiting_human` | `completed` | `stopped` | `failed` | `needs_verification`), honest crash recovery on daemon restart, scoped `Idempotency-Key` with SHA-256 payload fingerprints (`409 api/idempotency-conflict`), and durable `cancel_run` cancellation traces (solving native Grok Bot `Stop` trace loss).
- **Zero-Polling SSE Hub (`Last-Event-ID`):** Per-run 400-event ring buffers (30s terminal retention), 500-event global `/v1/events/stream`, `20s` `: keepalive` heartbeats, and a shared 64-slot SSE lease pool.
- **Complete Flat-Schema MCP Surface:**
  - All **12 DS-Bot-parity tools**: `grokbot_list_bots`, `grokbot_list_groups`, `grokbot_send_to_bot`, `grokbot_send_to_group`, `grokbot_get_run`, `grokbot_respond_run`, `grokbot_cancel_run`, `grokbot_read_history`, `grokbot_read_file`, `grokbot_read_memory`, `grokbot_write_memory`, `grokbot_emit_event`.
  - **11 Grok Bot-native & diagnostic tools**: `grokbot_search_x`, `grokbot_usage`, `grokbot_list_routines`, `grokbot_trigger_webhook`, `grokbot_bot_lifecycle`, `grokbot_daemon_bridge`, `grokbot_permission_inbox`, `grokbot_bot2bot_trace`, `grokbot_health`, `grokbot_capabilities`, `grokbot_pages`.
  - **4 MCP Resources**: `grokbot://team/bots`, `grokbot://team/groups`, `grokbot://bots/{botId}/memory`, `grokbot://groups/{groupId}/memory`.
  - Strict flat JSON Schemas (zero `$ref`/`$defs`/`oneOf`/`anyOf`/`allOf`), MCP `annotations`, typed `structuredContent`, dynamic scope-filtered `tools/list`, and `notifications/cancelled`.
- **3-Scope Markdown Memory & Event Ledger:** Deterministic `mem_<16hex>` IDs across `bot` (`8k`), `group` (`12k`), and `team` (`4k`) scopes plus `[[topic]].md`, reversible `journal.jsonl`, `looksSecret()` blocker, 14-day delete-readd containment guard, session-start frozen snapshots, and monthly sharded untrusted event ledgers (`events-YYYY-MM.jsonl` + private-bot isolation + `dryRun`).
- **SSRF-Safe Staged Uploads & Virtual Groups:** `POST /v1/uploads` (binary stream + inline base64, strictly blocking remote `http(s)://` URLs, `32 MiB`/file cap, magic-byte MIME sniffing, `file_<16hex>` scoped ring registry, RFC 6266 download headers) and fan-out/serial Virtual Group Orchestrator.
- **Opt-In OpenAI Compatibility & Output Schema Validation:** `/compat/openai/v1/{models,chat/completions}` mapping `grokbot/bot/<id|name>` and `grokbot/group/<id|name>` with `x-grokbot-run-id`, plus zero-dependency JSON Schema validation (`src/core/schema-validate.ts`) with single-retry repair prompts.

#### Multi-Transport Auto-Router (`L0`–`L5`)
- **L0 Zero-Touch Local Persistence (`0ms`):** Cross-platform (macOS/Linux/Windows) `.kblob` and RFC 4648 base32 `.blob` decoding + `fs.watch` zero-polling listener for roster, untruncated transcripts, all Routines, weekly usage cache, HITL approval inbox, bot2bot handoff traces, `send-journal`, `desktop-status.json`, `local-exec-daemon.json`, and Squirrel `sand-update-apply-marker.json`. 100% immune to `SAND_AWAY_PARK` 10-minute background sleep.
- **L1 Official Routine Webhooks (`Bearer crsr_...`):** Sends `Authorization: Bearer crsr_<key>` to `https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>` (`authMode: "bearer"` default; no HMAC), immediately transitions failed outbound POSTs to `failed`, and supports 3 return delivery modes: Local-Host Dropbox (`output.json` + atomic `.done` sentinel, immune to Early-ACK and 4,000-char truncation), Optional Public HTTPS Callback Relay, and Zero-Setup L0 Transcript Sync. Also includes multi-mode `standard-webhooks` (`whsec_`) and `hmac-hex` (`sha256=`) protocol handlers.
- **L3 Direct xAI `x_search` Turbo:** Optional 2–5s structured X/Twitter search via `POST https://api.grok.com/v1/responses` (`XAI_API_KEY`) with handle/date filters, citation parsing, daily USD budget caps, and zero Grok Bot weekly quota burn.
- **Advanced Opt-In Transports & Self-Healing:** Reverse Custom MCP Connector Task-Hub (`/hub/mcp`, OAuth 2.1 PKCE + fenced `lease_token` / `lease_generation` exposing `hub_claim_task`, `hub_report_progress`, `hub_submit_result`), strictly opt-in Resilient Pipe-CDP (`--remote-debugging-pipe` fd 3/4 → `0600` Unix socket, zero TCP debug ports), emergency pure-background i18n (EN/ZH) AX fallback, and Schema Self-Healing against Squirrel Electron updates.

#### Security & Production Guardrails
- **Hardcoded Secret-File Blacklist:** Compile-time refusal (`isForbiddenSecretPath()`) to read `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `box-secrets-push-state.v1.json`, `local-exec-daemon-credential.json`, `local-exec-daemon-connection.json`, or `*.token`.
- **Scoped `scrypt` Auth & DNS-Rebinding Guard:** `gb_live_*` tokens hashed with `scrypt` (`N=16384, r=8, p=1`) + `timingSafeEqual`, 6 scopes (`read`, `message`, `event:ingest`, `memory:write`, `approval`, `team:manage`), loopback `Host` allowlist, browser `Origin` rejection, query-token rejection, private-bot `404` non-leakage, sliding-window rate limits (`120 req/min`, max `4` concurrent runs), and redacted `api-audit.jsonl`.
- **Weekly Quota Guard & Prompt-Injection Quarantine:** Automatic pre-dispatch quota check (`warnAtPercent: 75`, `blockNonCriticalAtPercent: 90`, `wouldRefuseSend`) + daily L3 `$2.00/day` cap; Unicode bidi/zero-width stripping and random-nonce `<<<UNTRUSTED_GROKBOT_DATA_<nonce>>>>` envelopes with heuristic `securityFlags[]`.

#### CLI, Multi-Client Plugins & Open-Source DX
- **CLI (`grokbot-link` / `gblink`):** Zero-polling `baton` (`send`, `wait --mode any|all`, `--cwd` Git diff proof, deterministic exit codes `0/2/3/124/1`), dry-run `doctor [--fix] [--json]`, `init --client antigravity|claude|codex|cursor`, `webhook`, `fleet plan/export`, live ANSI `top`, and fast read commands (`bots`, `routines`, `usage`, `inbox`, `trace`, `search-x`, `memory`, `events`, `groups`, `serve`, `mcp`).
- **Ecosystem Packaging:** Plugins and skills for Google Antigravity, Claude Code, OpenAI Codex, and Cursor; MCP Registry manifest (`server.json`), `llms.txt`, `llms-install.md`, pure-SMIL `assets/demo.svg`, 4K `assets/architecture.png`, full docs (`ARCHITECTURE.md`, `WEBHOOKS.md`, `SECURITY.md`, `API.md`, `CLI.md`, `MIGRATION.md`), sanitized examples, VHS terminal demo script, GitHub Actions CI/CD, and Apache-2.0 `LICENSE` + `NOTICE`.

[Unreleased]: https://github.com/euanformoney/grokbot-link/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/euanformoney/grokbot-link/releases/tag/v0.1.0
