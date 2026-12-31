# `grokbot-link` API & MCP Reference

**`grokbot-link`** is an open-source (**Apache-2.0**), zero-dependency local control plane for **Grok Bot** (`github.com/euanformoney/grokbot-link`, Node.js `>=22.13.0`). A single loopback server (`http://127.0.0.1:17840`) backed by one shared `GrokbotLinkService` core serves four protocol surfaces with identical authentication, SQLite WAL durability, Quota Guard enforcement, and prompt-injection quarantine: **REST `/v1/*`**, **Server-Sent Events (SSE) with `Last-Event-ID`**, **Model Context Protocol (MCP) `2025-03-26`** (23 client tools + 3 reverse Connector Hub tools + 4 Resources), and **Opt-In OpenAI Compatibility (`/compat/openai/v1/*`)**.

> **Related Docs:** [CLI Reference](./CLI.md) · [Architecture](./ARCHITECTURE.md) · [Webhooks Guide](./WEBHOOKS.md) · [Security Model](./SECURITY.md) · [Migration Guide](./MIGRATION.md)

---

## 1. Protocol Surfaces at a Glance

| Surface | Base Path / Transport | Spec / Format | Auth Mechanism | Streaming Support | Primary Use Case |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REST Control Plane** | `http://127.0.0.1:17840/v1/*` | JSON over HTTP/1.1 | `Authorization: Bearer gb_live_...` | Via paired SSE routes | Scripts, CI/CD, custom orchestrators, `baton` CLI |
| **Zero-Polling SSE** | `/v1/runs/:runId/events` & `/v1/events/stream` | `text/event-stream` | `Authorization: Bearer gb_live_...` | Push frames + `Last-Event-ID` replay | Zero-polling run settlement, multi-run racing, live telemetry |
| **MCP Streamable HTTP** | `POST /mcp` (`DELETE /mcp` → `204`) | MCP `2025-03-26` JSON-RPC 2.0 | `Authorization: Bearer gb_live_...` | JSON or `text/event-stream` | Cursor, VS Code, persistent multi-client MCP hubs |
| **MCP `stdio` Bridge** | `grokbot-link mcp` | MCP `2025-03-26` JSON-RPC 2.0 | Auto-discovers `cli-token.txt` / env | `notifications/progress` & `cancelled` | Google Antigravity, Claude Code, OpenAI Codex |
| **Reverse Connector Hub** | `POST /hub/mcp` *(L2)* | MCP `2025-03-26` + OAuth 2.1 PKCE | OAuth 2.1 Bearer + Fenced Leases | Cooperative progress & cancel | Cloud Grok Bot sandboxes claiming tasks while Mac is offline |
| **OpenAI Compatibility** | `/compat/openai/v1/*` *(Opt-In)* | OpenAI Chat Completions API | `Authorization: Bearer gb_live_...` | `stream: true` SSE + `[DONE]` | OpenAI SDK, LangChain, Open WebUI, Continue, Zed |

---

## 2. Discovery, Authentication, Scopes & Transport Security

### 2.1 Endpoint Auto-Discovery (`0600`)
When `grokbot-link serve` starts on `127.0.0.1:17840` (configurable via `GROKBOT_LINK_HOST` and `GROKBOT_LINK_PORT`), it atomically writes `~/.grokbot-link/api-endpoint.json` with `0600` permissions and removes it cleanly on shutdown:

```json
{
  "version": 1,
  "pid": 48120,
  "instanceId": "inst_7c91e04b12a3",
  "baseUrl": "http://127.0.0.1:17840",
  "mcpUrl": "http://127.0.0.1:17840/mcp",
  "startedAt": "2026-12-31T08:00:00.000Z"
}
```

### 2.2 Scoped `scrypt` Bearer Authentication
- **Token format:** `gb_live_<keyId8hex>_<256bit>` (example: `gb_live_a1b2c3d4_...`).
- **Storage:** Hashed with `scrypt` (`N=16384, r=8, p=1`, 16-byte random salt) in `0600` `~/.grokbot-link/api-tokens.json` and verified via constant-time `crypto.timingSafeEqual`. Plaintext tokens are never persisted in `api-tokens.json` or logged to `api-audit.jsonl`.
- **Client header:**
  ```http
  Authorization: Bearer gb_live_<keyId8hex>_<secret>
  ```
- **Query tokens forbidden:** Passing `?token=...` in a URL always fails with `401 api/token-in-query`.

### 2.3 Six Authorization Scopes

Both REST authorization middleware and MCP `tools/list` dynamically filter capabilities by token scope:

| Scope | Risk Level | Permitted Operations |
| :--- | :---: | :--- |
| `read` | Standard | Health, capabilities, bot/group listing, history reads, `fileRef` downloads, usage, routines, permission inbox, bot2bot trace, memory reads |
| `message` | Standard | Send messages to bots/groups, trigger webhooks, run `search_x`, cancel runs, respond to structured `question` prompts, stage uploads |
| `event:ingest` | Standard | Append untrusted external events via `POST /v1/events` or `grokbot_emit_event` |
| `memory:write` | Standard | Add, edit, or delete 3-scope Markdown memory entries (`bot`, `group`, `team`) |
| `approval` | **High-Risk** | Respond to approval-gated runs (`confirmHighRisk: true` required when minting token) |
| `team:manage` | **High-Risk** | Create/modify virtual groups, bot lifecycle mutations, administrative controls (`confirmHighRisk: true` required) |

### 2.4 Loopback DNS-Rebinding & Rate-Limit Invariants
- **Loopback `Host` validation:** When bound to loopback (`127.0.0.1`), requests with a non-loopback `Host` header (anything other than `127.0.0.1`, `localhost`, or `[::1]`) are rejected with `403 api/host-forbidden`.
- **Browser `Origin` rejection:** Any request carrying an `Origin` header is rejected with `403 api/origin-forbidden` to block cross-site local attacks.
- **Private-bot stealth:** Requests referencing an unauthorized private Bot always return `404 bot/not-found` (never `403`) so private Bot existence is never leaked.
- **Default per-token limits** (configurable in `~/.grokbot-link/config.json`):
  - Sliding-window request rate limit: **`120 req/min`** (`429 api/rate-limited`)
  - Maximum concurrent active runs: **`4`** (`429 api/concurrent-run-limit`)
  - Shared global SSE connection lease pool: **`64`** (`429 api/sse-connection-limit`)
  - Global in-flight request body budget: **`128 MiB`** (`429 api/payload-budget-exceeded`)

### 2.5 Scoped `Idempotency-Key` Contract
All dispatch endpoints (`POST /v1/bots/:id/messages`, `POST /v1/groups/:id/messages`, `POST /v1/webhooks/:alias/trigger`, and MCP equivalents) accept an optional `Idempotency-Key` header or `idempotencyKey` JSON parameter (`<= 200` characters).

- **Composite scope key:** `JSON.stringify([tokenId, targetKind, targetId, key])` (canonical JSON tuple stored in SQLite WAL — avoids `node:sqlite` NUL-byte truncation and cannot collide across tokens or targets).
- **SHA-256 payload fingerprint:** Stored alongside the SQLite WAL `runs` row in a single **Persist-Before-Dispatch** transaction.
- **Replay & conflict behavior:**
  - Same key + identical payload fingerprint → replays the original `Run` without consuming another run slot or re-triggering the Bot.
  - Same key + different payload fingerprint → returns **`409 api/idempotency-conflict`**.
  - Client disconnects before dispatch completes → pre-dispatch idempotency key is released cleanly so retries succeed.

---

## 3. Canonical Data Models

### 3.1 Public `Run` Object (`toPublicRunView`)

Every run-returning REST route and MCP tool emits the same canonical `Run` schema:

```json
{
  "runId": "run_9f3a1c8e2b04",
  "target": {
    "kind": "bot",
    "id": "bot_01j9x7k...",
    "name": "X-Scout"
  },
  "mode": "chat",
  "status": "completed",
  "transport": "l1-webhook",
  "deliveryMode": "dropbox",
  "createdAt": "2026-12-31T08:10:00.000Z",
  "startedAt": "2026-12-31T08:10:00.042Z",
  "finishedAt": "2026-12-31T08:10:14.310Z",
  "output": {
    "text": "<<<UNTRUSTED_GROKBOT_DATA_a4f9... source=\"bot_reply\" taint=\"untrusted\">>>\n...\n<<<END_UNTRUSTED_GROKBOT_DATA_a4f9...>>>",
    "truncated": false,
    "fullFileRef": null,
    "quarantineNonce": "a4f912c08e31b7d29011f4aa",
    "securityFlags": [],
    "messages": [
      {
        "botId": "bot_01j9x7k...",
        "name": "X-Scout",
        "text": "...",
        "time": 1798704614310
      }
    ],
    "deliverables": [
      {
        "fileRef": "file_4e81d0a7f912c304",
        "name": "output.json",
        "mime": "application/json",
        "size": 12480,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb924..."
      }
    ]
  },
  "pendingAction": null,
  "usage": null,
  "quotaSnapshot": {
    "source": "cache",
    "percentUsed": 14.2,
    "remainingPercent": 85.8,
    "hoursUntilReset": 94.5,
    "wouldRefuseSend": false,
    "budgetStatus": "ok"
  },
  "error": null
}
```

#### Deterministic `Run` Status Lifecycle

| Status | Terminal? | Description |
| :--- | :---: | :--- |
| `queued` | No | Persisted in SQLite WAL; awaiting dispatch or group room turn |
| `running` | No | Dispatched to transport (L1 webhook, L2 hub, L3 API, or opt-in L4/L5) |
| `waiting_human` | Paused | Blocked on a human action (`pendingAction` populated with `actionId` and `canRespondViaApi`) |
| `completed` | Yes | Settled cleanly via Dropbox `.done` sentinel, HTTPS callback, L0 transcript sync, or L3 response |
| `stopped` | Yes | Explicitly cancelled (`api/cancelled`) or interrupted by daemon restart (`api/host-restarted`) |
| `failed` | Yes | Outbound dispatch failed, transport errored, or Quota Guard refused execution (`quota/blocked`) |
| `needs_verification` | Yes | Daemon crashed mid-run and post-restart reconciliation could not prove completion from `.kblob` |

#### Honest `pendingAction.canRespondViaApi` Matrix

| `pendingAction.kind` | `v0.1.0` (L0+L1) | Opt-In L4/L5 (M3) | Required Scope / Behavior |
| :--- | :---: | :---: | :--- |
| `question` (L1/L2 structured prompt) | `true` | `true` | `message` scope via `POST /v1/runs/:runId/respond` |
| `widget` (Electron choice card) | `false` + `grokbot://` link | `true` *(non-sensitive)* | Returns `403 api/action-not-permitted` when `canRespondViaApi: false` |
| `local-tool-permission` / `approval` | `false` + `grokbot://` link | `approval` scope *(policy-gated)* | Privacy approvals stay `false` permanently |
| `secret` / `browser_hold` (login, 2FA, CAPTCHA) | **`false` (permanent)** | **`false` (permanent)** | Always `403 api/action-not-permitted`; user completes in `Grok Bot.app` |

### 3.2 Prompt-Injection Quarantine Envelope
All untrusted external replies, X posts, and web outputs pass through `quarantineUntrustedText()` (`src/core/quarantine.ts`), which strips Trojan Source Unicode bidirectional controls and zero-width characters, neutralizes boundary look-alikes, scans for heuristic hijack signatures, and wraps output with a per-call 96-bit cryptographic nonce:

```text
<<<UNTRUSTED_GROKBOT_DATA_<24hex_nonce> source="<source>" taint="untrusted">>>
...sanitized untrusted payload...
<<<END_UNTRUSTED_GROKBOT_DATA_<24hex_nonce>>>>
```

Possible `securityFlags[]` values: `bidi_controls_stripped`, `zero_width_stripped`, `prompt_override_attempt`, `role_hijack_attempt`, `system_delimiter_spoof`, `tool_or_exec_coercion`, `credential_exfil_probe`.

---

## 4. REST `/v1/*` Endpoint Reference

All paths below are relative to `http://127.0.0.1:17840`. Unless noted otherwise, every endpoint requires `Authorization: Bearer gb_live_...`.

### 4.1 Health & Capability Matrix

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/health` | `read` | Control plane status, SQLite WAL state, L0 persistence health, `local-exec-daemon` PID liveness, Squirrel update marker, and active SSE lease count |
| `GET` | `/v1/capabilities` | `read` | Full `CapabilityMatrix` across L0–L5 (`available`, `configured`, `status`, `zeroFocusSteal`, `survivesAwayPark`, `openDebugPorts`), preferred routes, and `quota` snapshot |

```bash
curl -sS -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  http://127.0.0.1:17840/v1/capabilities | jq '.activeTransports, .quota'
```

### 4.2 Bots, Virtual Groups & Transcripts

| Method | Path | Scope | Query / Body Parameters | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/v1/bots` | `read` | `?includeHidden=false&includeArchived=false` | 0ms L0 roster merged with live local run counts and configured webhook aliases |
| `GET` | `/v1/bots/:id/history` | `read` | `?limit=60&cursor=<cur>&includeToolCalls=false` | 0ms untruncated `.kblob` transcript (`limit` max `200`); registers `fileRef` handles for attachments |
| `POST` | `/v1/bots/:id/messages` | `message` | Body: `{ text, attachments?, waitSeconds? (0..300), idempotencyKey?, transport?, outputSchema?, critical? }` · Header: `Idempotency-Key` | Persist-Before-Dispatch run creation; returns `200` if settled within `waitSeconds` or `202` if still active |
| `GET` | `/v1/groups` | `read` | — | Lists native Grok Bot groups (`isGroup: true`) plus local virtual groups (`~/.grokbot-link/groups.json`) |
| `POST` | `/v1/groups` | `team:manage` | Body: `{ name, members[], mode: "fanout"\|"serial", description?, workDir? }` | Creates a local virtual group for multi-bot orchestration |
| `GET` | `/v1/groups/:id/history` | `read` | `?limit=60&cursor=<cur>` | Reads aggregated group history and active round metadata |
| `POST` | `/v1/groups/:id/messages` | `message` | Body: `{ text, mentions?, attachments?, waitSeconds?, idempotencyKey? }` | Dispatches a fan-out or serial virtual group run (`target.kind: "group"`) |

```bash
# Async Persist-Before-Dispatch send with Idempotency-Key (returns 202 + runId)
curl -sS -X POST http://127.0.0.1:17840/v1/bots/X-Scout/messages \
  -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: nvda-sentiment-2026-12-31" \
  -d '{
    "text": "Summarize the top 5 $NVDA developer threads on X from the last 24h.",
    "waitSeconds": 0
  }'
```

### 4.3 Runs Lifecycle

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/runs` | `read` | Lists recent runs (`?limit=50&targetId=<id>&status=<status>`) |
| `GET` | `/v1/runs/:runId` | `read` | Returns current public `Run` view (`?includeToolCalls=true` optional); re-checks token target scope |
| `GET` | `/v1/runs/:runId/events` | `read` | Zero-polling per-run SSE stream (supports `Last-Event-ID`; see [Section 5](#5-server-sent-events-sse--last-event-id)) |
| `POST` | `/v1/runs/:runId/respond` | `message` or `approval` | Answers a `waiting_human` run. Body: `{ actionId, choice?, answer?, action?, values? }`. Enforces optimistic `actionId` lock (`409 run/stale-action`) |
| `POST` | `/v1/runs/:runId/cancel` | `message` | Durably records `stopped` (`api/cancelled`) in SQLite, withdraws queued sends, and cancels active waiters. Idempotent on already-terminal runs |

### 4.4 Staged Uploads & Auth-Scoped `fileRef` Downloads

| Method | Path | Scope | Constraints & Security |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/uploads` | `message` | Accepts raw binary (`Content-Type: application/octet-stream` + `X-Filename-Utf8`) **or** JSON `{ name, data }` (Base64 / `data:<mime>;base64,...`). **Strictly rejects remote `http(s)://` URLs (`400 api/ssrf-blocked`).** Limits: `32 MiB`/file, `20` live uploads / `128 MiB` / `30 min` TTL per token. Returns `{ uploadId: "upl_<16hex>", name, mime, size, sha256, expiresAt }`. |
| `GET` | `/v1/files/:fileRef` | `read` | Downloads a `file_<16hex>` artifact from the 4,000-entry ring registry. Re-verifies token authorization before and after reading bytes, sniffs magic-byte MIME, and sets RFC 6266 safe `Content-Disposition` (`filename` + `filename*=UTF-8''...`). |

```bash
# Binary upload staging with UTF-8 filename header
curl -sS -X POST http://127.0.0.1:17840/v1/uploads \
  -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename-Utf8: quarterly-report.pdf" \
  --data-binary @./quarterly-report.pdf
```

### 4.5 Three-Scope Markdown Memory

Memory is stored in human-readable Markdown under `~/.grokbot-link/memory/` (`bot`: `8,000` chars cap, `group`: `12,000` chars cap, `team`: `4,000` chars cap; `<= 300` chars/entry; `[[topic]].md` `<= 16,000` chars; max `40` topics/scope). Entry IDs are deterministic `mem_<16hex>` hashes. All writes pass through `looksSecret()` (`400 memory/secret-rejected`), log reversible diffs to `journal.jsonl`, and enforce a **14-day delete-readd guard** (`>= 0.8` token containment with `>= 2` tokens → `409 memory/readd-blocked`).

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/bots/:id/memory` | `read` | Read bot memory (`?q=<case-insensitive substring>`) |
| `POST` | `/v1/bots/:id/memory` | `memory:write` | Add bot memory entry `{ text, topic? }` |
| `PATCH` | `/v1/bots/:id/memory/:entryId` | `memory:write` | Edit existing entry `{ text }` |
| `DELETE` | `/v1/bots/:id/memory/:entryId` | `memory:write` | Delete entry and record 14-day re-add guard tombstone |
| `GET` / `POST` / `PATCH` / `DELETE` | `/v1/groups/:id/memory[/:entryId]` | `read` / `memory:write` | Identical CRUD contract for `group` scope |
| `GET` / `POST` / `PATCH` / `DELETE` | `/v1/team/memory[/:entryId]` | `read` / `memory:write` | Identical CRUD contract for shared `team` scope |

### 4.6 Untrusted External Event Ledger & Global SSE Stream

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/events` | `event:ingest` | Appends an external event stamped `trust: "external_untrusted"` to monthly sharded `events-YYYY-MM.jsonl` (private bots isolated into `events-priv-<botId>-YYYY-MM.jsonl`). Body: `{ source, type, eventId?, threadKey?, title?, summary?, payload?, target?, dryRun? }`. Deduplicates on `(tokenId, book, source, eventId)`: returns **`202`** (`accepted` / `dry_run`) or **`200`** (`duplicate`). |
| `GET` | `/v1/events/stream` | `read` | Global SSE bus (`?botId=&groupId=&types=`), 500-event ring buffer, `Last-Event-ID` replay. |

### 4.7 Grok Bot-Native REST Endpoints

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/usage` | `read` | 0ms L0 `weekly-usage.cache` telemetry (`percentUsed`, `remainingPercent`, `nextResetAt`, `hoursUntilReset`, `wouldRefuseSend`, `prepaidBalanceCents`, `budgetStatus`) |
| `GET` | `/v1/routines` | `read` | 0ms L0 `automations.last-listed` reader (`?bot=&enabledOnly=&triggerType=`) — 100% immune to `SAND_AWAY_PARK` |
| `GET` | `/v1/inbox` | `read` | 0ms L0 HITL permission & widget card aggregator (`?bot=&includeResolved=`) with `grokbot://` deep links |
| `GET` | `/v1/trace` | `read` | 0ms L0 bot-to-bot (`fromAgent` / `toAgent`) handoff graph (`?bot=&sinceIso=&limit=`) |
| `POST` | `/v1/search/x` | `message` | Dual-mode X search (`{ query, mode?: "auto"\|"fast"\|"deep", bot?, allowedHandles?, excludedHandles?, fromDate?, toDate?, limit?, includeQuotes?, outputSchema? }`). Routes `fast`/`auto` to L3 xAI `x_search` when `XAI_API_KEY` is set, or `deep` to L1 Bot + Dropbox |
| `GET` | `/v1/webhooks` | `read` | Lists registered Routine Webhook aliases (all secret tokens redacted) |
| `POST` | `/v1/webhooks/:alias/trigger` | `message` | Triggers a named L1 Routine Webhook (`Authorization: Bearer crsr_...` by default; fail-closed HTTPS SSRF guard; immediate `failed` transition on outbound error) |
| `POST` | `/v1/callbacks/:token` | *Single-use token* | Inbound result callback bound strictly to one `runId` (`Authorization: Bearer <callbackToken>`, max `256 KiB` JSON body). Resolves the run and broadcasts `run.completed` on SSE |

---

## 5. Server-Sent Events (SSE) & `Last-Event-ID`

`grokbot-link` eliminates polling loops completely. Clients subscribe to per-run or global SSE feeds and reconnect cleanly without missing a single frame.

### 5.1 Wire Format & Ring Buffers

| Endpoint | Ring Buffer | Terminal Retention | Keepalive Interval | Lease Pool |
| :--- | :---: | :---: | :---: | :---: |
| `GET /v1/runs/:runId/events` | `400` frames per run | `30s` grace after terminal state | `20s` (`: keepalive\n\n`) | Shared `64`-slot pool |
| `GET /v1/events/stream` | `500` global frames | Rolling buffer | `20s` (`: keepalive\n\n`) | Shared `64`-slot pool |

Every frame carries a monotonic composite ID (`id: <runId>:<seq>` or `id: global:<seq>`):

```text
: keepalive

id: run_9f3a1c8e2b04:1
event: run.started
data: {"runId":"run_9f3a1c8e2b04","status":"running","transport":"l1-webhook","timestamp":"2026-12-31T08:10:00.042Z"}

id: run_9f3a1c8e2b04:2
event: progress.heartbeat
data: {"runId":"run_9f3a1c8e2b04","phase":"awaiting_dropbox_done","elapsedMs":5000}

id: run_9f3a1c8e2b04:3
event: run.completed
data: {"runId":"run_9f3a1c8e2b04","status":"completed","run":{...}}
```

### 5.2 Complete SSE Event Catalog

| Event Type | Stream | Description |
| :--- | :--- | :--- |
| `hello` | Global | Initial handshake confirming connection and current head event ID |
| `run.started` | Run + Global | Run entered `running` state after Persist-Before-Dispatch |
| `progress.heartbeat` | Run | Transport heartbeat / phase progress (`awaiting_dropbox_done`, L2 `hub_report_progress`) |
| `delta` | Run | Streaming text chunk (when transport emits incremental deltas) |
| `tool.call` / `tool.result` | Run | Structured tool step telemetry (when observed by transport) |
| `group.message` | Run + Global | Individual bot turn completed inside a virtual or native group run |
| `human.required` | Run + Global | Run paused in `waiting_human` with `pendingAction` (`actionId`, `canRespondViaApi`, `deepLink`) |
| `run.resumed` | Run + Global | Valid `respond` accepted; run returned to `running` |
| `run.completed` | Run + Global | Terminal success snapshot with full `Run` object |
| `run.failed` | Run + Global | Terminal failure snapshot with sanitized `error: { code, message }` |
| `run.stopped` | Run + Global | Terminal cancellation snapshot (`api/cancelled` or `api/host-restarted`) |
| `external.event` | Global | Untrusted event appended via `POST /v1/events` |
| `group.updated` | Global | Virtual group roster or configuration updated |
| `shutdown` | Run + Global | Control plane shutting down gracefully |

### 5.3 Lossless Reconnect & Backpressure Guarantees
- **Auth-first lease admission:** Authentication, target visibility, and query validation execute **before** acquiring an SSE slot, so `400`/`401`/`403`/`404` always beat `429 api/sse-connection-limit` (returned as JSON before writing `text/event-stream` headers).
- **`Last-Event-ID` resume:** Reconnecting clients pass `Last-Event-ID: <runId>:<lastSeq>`. All newer frames in the ring buffer replay in order without duplicates. If the run already settled and its 30s grace window expired, subscribing immediately emits one terminal `run.<status>` frame and closes cleanly.
- **Enterprise backpressure & live revocation (M3):** Replay pauses at `256 KiB` queued bytes awaiting socket `drain` (15s timeout), slow consumers exceeding `2 MiB` unsent bytes are forcefully disconnected, closed sockets are reclaimed within `1500ms`, and revoking a token or flipping a bot to `private` immediately severs active SSE streams.

```bash
# Subscribe with lossless Last-Event-ID resume
curl -N \
  -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  -H "Last-Event-ID: run_9f3a1c8e2b04:1" \
  http://127.0.0.1:17840/v1/runs/run_9f3a1c8e2b04/events
```

---

## 6. MCP `2025-03-26` Reference (23 + 3 Tools & 4 Resources)

`grokbot-link` implements the **Model Context Protocol (`2025-03-26`)** over both:
- **Streamable HTTP:** `POST http://127.0.0.1:17840/mcp` (and `DELETE /mcp` → `204` session cleanup)
- **Zero-Dependency `stdio` Bridge:** `grokbot-link mcp` (thin proxy that auto-discovers `api-endpoint.json` or auto-starts the local daemon without importing `node:sqlite`, eliminating Node 22 stderr `ExperimentalWarning` noise)

### 6.1 Universal MCP Schema & Protocol Invariants
- **Strictly Flat JSON Schemas:** Every tool `inputSchema` uses only `type: "object"`, `properties`, `required`, and `additionalProperties: false` — **zero** `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, or `const` (verified by `isFlatJsonSchema()` in `src/core/schema-validate.ts`) so Anthropic Claude, Google Gemini, OpenAI GPT, and Codex validate every tool without error.
- **Dual Return Payload:** Every successful `tools/call` returns human-readable JSON in `content: [{ type: "text", text }]` **and** machine-typed `structuredContent` (images `<= 16 MiB` also include `{ type: "image", data, mimeType }`).
- **Tool Annotations & Lifecycle:** Every tool declares MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), supports `notifications/progress` heartbeats, and honors `notifications/cancelled` via `AbortController`.
- **Sanitized Error Envelope:** Failures return `{ isError: true, content: [{ type: "text", text: "{\"error\":{\"code\":\"...\",\"message\":\"...\"}}" }] }` scrubbed by `sanitizeErrorMessage()`.

### 6.2 Category 1 — 12 DS-Bot-Parity Core Client Tools

| # | Tool Name | Scope | Annotations (`RO`/`Dest`/`Idem`/`Open`) | Required Params | Optional Params | `structuredContent` Contract |
| :-: | :--- | :--- | :---: | :--- | :--- | :--- |
| 1 | `grokbot_list_bots` | `read` | `T / F / T / F` | *(none)* | `includeHidden`, `includeArchived` | `{ bots: BotRecord[] }` (0ms L0 + live run counts + webhook aliases) |
| 2 | `grokbot_list_groups` | `read` | `T / F / T / F` | *(none)* | *(none)* | `{ groups: GroupRecord[] }` (native + local virtual groups) |
| 3 | `grokbot_send_to_bot` | `message` | `F / F / F / T` | `bot` | `text`, `attachments`, `mode` (`"chat"`), `waitSeconds` (`0..300`), `idempotencyKey`, `transport`, `outputSchema`, `critical` | Public `Run` object (Persist-Before-Dispatch + Quota Guard) |
| 4 | `grokbot_send_to_group` | `message` | `F / F / F / T` | `group` | `text`, `attachments`, `mentions`, `waitSeconds` (`0..300`), `idempotencyKey` | Public `Run` object (`target.kind: "group"`, fan-out or serial) |
| 5 | `grokbot_get_run` | `read` | `T / F / T / F` | `runId` | `includeToolCalls` | Public `Run` object (re-checks token visibility + scrubs error) |
| 6 | `grokbot_respond_run` | `card:respond` (`message` or `approval`) | `F / F / F / T` | `runId`, `actionId` | `choice`, `answer`, `action`, `values` | Updated `Run` object (`409 run/stale-action`, `403 api/action-not-permitted`) |
| 7 | `grokbot_cancel_run` | `message` | `F / T / T / F` | `runId` | *(none)* | `Run` (`status: "stopped"`, `error.code: "api/cancelled"`), idempotent |
| 8 | `grokbot_read_history` | `read` | `T / F / T / F` | `kind` (`"bot"\|"group"`), `id` | `limit` (`40`, max `200`), `cursor`, `includeToolCalls` | `{ targetId, items[], cursor, hasMore, running, source }` + registered `fileRef`s |
| 9 | `grokbot_read_file` | `read` | `T / F / T / F` | `fileRef` (`file_<16hex>`) | *(none)* | Image `<=16 MiB` → `image` block + meta; text `<=256 KiB` → inline `text`; else `{ downloadPath: "/v1/files/<ref>" }` |
| 10 | `grokbot_read_memory` | `memory:read` (`read`) | `T / F / T / F` | `kind` (`"bot"\|"group"\|"team"`) | `id`, `q` | `{ entries: [{ id, scope, topic, text, pinned, added }] }` |
| 11 | `grokbot_write_memory` | `memory:write` | `F / F / F / F` | `kind` (`"bot"\|"group"\|"team"`) | `action` (`"add"\|"edit"\|"delete"`), `id`, `entryId`, `text`, `topic` | `{ entry }` / `{ deleted: true, id }` (with `looksSecret` & 14-day guard) |
| 12 | `grokbot_emit_event` | `event:ingest` | `F / F / T / F` | `source`, `type` | `eventId`, `threadKey`, `title`, `summary`, `payload`, `target`, `dryRun` | `{ ledgerEventId: "ev_<12hex>", status: "accepted"\|"dry_run"\|"duplicate", matchedSubscriptions }` |

### 6.3 Category 2 — 11 Grok Bot-Native & Control-Plane Client Tools (Total: 23 Client Tools)

| # | Tool Name | Scope | Primary Layer | Required Params | Optional Params | `structuredContent` Contract |
| :-: | :--- | :--- | :---: | :--- | :--- | :--- |
| 13 | `grokbot_search_x` | `read` | **L3** (`fast`/`auto`) or **L1** (`deep`) | `query` | `mode` (`"auto"\|"fast"\|"deep"`), `bot`, `allowedHandles`, `excludedHandles`, `fromDate`, `toDate`, `limit`, `includeQuotes`, `outputSchema` | `{ ok, modeUsed, transport, posts[], citations[], costEstimateUsd?, quarantinedText, quarantineNonce, securityFlags[], rawArtifactRef? }` |
| 14 | `grokbot_usage` | `read` | **L0** (`0ms`) | *(none)* | `forceLiveRefresh`, `includeProjection` | `{ source, planLabel, percentUsed, remainingPercent, nextResetAt, hoursUntilReset, wouldRefuseSend, additionalUsageLimitHasRoom, prepaidBalanceCents, budgetStatus }` |
| 15 | `grokbot_list_routines` | `read` | **L0** (`0ms`, sleep-proof) | *(none)* | `bot`, `enabledOnly`, `triggerType`, `includeRuns` | `{ total, matched, writerVersion, routines[] }` |
| 16 | `grokbot_trigger_webhook` | `message` | **L1** (`Bearer crsr_`) | `alias` | `payload`, `authMode`, `idempotencyKey`, `attachDropbox`, `waitSeconds`, `outputSchema` | `{ runId, webhookId, httpStatus, remoteRunUuid?, dropboxDir?, deliveryState, replyText?, validatedOutput?, quarantineNonce? }` |
| 17 | `grokbot_bot_lifecycle` | `read` (`team:manage` for CRUD) | **L0** (`inspect`/`export_template`), **L4/L5** (CRUD) | `action` (`"inspect"\|"export_template"\|"create"\|"update"\|"delete"`) | `bot`, `name`, `description`, `shape`, `color`, `systemPrompt`, `promptFile`, `confirmName` | `{ ok, action, bot, templateJson?, transportUsed }` (`delete` requires exact `confirmName`; Main Bot protected) |
| 18 | `grokbot_daemon_bridge` | `read` (`message` for `stage_input`) | **L0** + Dropbox | `action` (`"status"\|"stage_input"\|"read_artifact"\|"list_artifacts"`) | `runId`, `localPaths`, `artifactName` | `{ daemon: DaemonStatus, stagedPaths?, artifactFileRef?, sha256? }` |
| 19 | `grokbot_permission_inbox` | `read` | **L0** (`0ms`) | *(none)* | `bot`, `includeResolved` | `{ pendingCount, items: PermissionInboxItem[] }` (includes `grokbot://` deep links) |
| 20 | `grokbot_bot2bot_trace` | `read` | **L0** (`0ms`) | *(none)* | `bot`, `sinceIso`, `limit` | `{ edges: Bot2BotEdge[], handoffs: Bot2BotHandoff[], bot2botUiEnabled? }` |
| 21 | `grokbot_health` | `read` | **Control Plane + L0** | *(none)* | *(none)* | `{ ok, version, uptimeMs, sqliteWal, desktop, daemon, updateMarker, activeSseLeases, security }` |
| 22 | `grokbot_capabilities` | `read` | **Router (L0–L5)** | *(none)* | *(none)* | Full `CapabilityMatrix` across L0–L5 + preferred transports + quota snapshot |
| 23 | `grokbot_pages` | `read` | **L0** (`libraryPins`) + opt-in **L4** | `action` (`"list"\|"read"\|"export_markdown"`) | `bot`, `pageId`, `outFile` | `{ pages[], contentMarkdown?, savedPath? }` |

> **Structured `outputSchema` Validation:** When `outputSchema` is passed to `grokbot_send_to_bot`, `grokbot_trigger_webhook`, or `grokbot_search_x`, `src/core/schema-validate.ts` extracts JSON (raw, fenced, or prose-embedded), validates against `type`, `required`, `properties`, `additionalProperties`, `items`, `enum`, `minimum`/`maximum`, `exclusiveMinimum`/`exclusiveMaximum`, `minLength`/`maxLength`, `minItems`/`maxItems`, and caps automated repair retries at `MAX_SCHEMA_REPAIR_RETRIES = 1` to protect weekly quota.

### 6.4 Reverse Custom MCP Connector Task-Hub Tools (`/hub/mcp`, L2 — 3 Tools)

Exposed on `/hub/mcp` (Streamable HTTP + OAuth 2.1 PKCE / DCR / Bearer) exclusively for **cloud Grok Bot sandboxes** pulling tasks when the user's laptop is asleep or offline. Host shell execution is **never** exposed on `/hub/mcp`.

| # | Hub Tool Name | Required Params | Optional Params | Fenced Lease Semantics |
| :-: | :--- | :--- | :--- | :--- |
| H1 | `hub_claim_task` | `botName` | *(none)* | Atomically claims next queued run for `botName`, minting a single-holder `leaseToken` and monotonically incrementing `leaseGeneration` |
| H2 | `hub_report_progress` | `runId`, `leaseToken`, `leaseGeneration` | `phase`, `percent`, `note` | Emits SSE `progress.heartbeat`; returns `{ ok: true, cancel: boolean }` so the cloud bot can stop cooperatively on `grokbot_cancel_run` |
| H3 | `hub_submit_result` | `runId`, `leaseToken`, `leaseGeneration`, `status` | `summary`, `data`, `artifacts` | Verifies active `leaseToken` & `leaseGeneration` (**stale leases rejected with `409`**), settles the SQLite run, and wakes waiting SSE / `baton` clients |

### 6.5 Four MCP Resources (`resources/list`, `resources/read`) & Legacy Aliases

| Resource URI | Scope | MIME Type | Content |
| :--- | :--- | :--- | :--- |
| `grokbot://team/bots` | `read` | `application/json` | Live 0ms L0 bot roster + active run counts |
| `grokbot://team/groups` | `read` | `application/json` | Native and local virtual group roster |
| `grokbot://bots/{botId}/memory` | `memory:read` (`read`) | `application/json` | Bot-scoped 3-scope Markdown memory entries |
| `grokbot://groups/{groupId}/memory` | `memory:read` (`read`) | `application/json` | Group-scoped 3-scope Markdown memory entries |

Hidden backward-compatibility aliases (`list_bots`, `list_groups`, `send_to_bot`, `send_to_group`) route transparently to their `grokbot_*` counterparts without appearing in `tools/list`.

### 6.6 MCP JSON-RPC 2.0 Wire Example

```bash
# Initialize Streamable HTTP MCP session
curl -sS -X POST http://127.0.0.1:17840/mcp \
  -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-03-26",
      "capabilities": {},
      "clientInfo": { "name": "curl-client", "version": "1.0.0" }
    }
  }'

# Call grokbot_usage (0ms local cache)
curl -sS -X POST http://127.0.0.1:17840/mcp \
  -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "grokbot_usage",
      "arguments": {}
    }
  }'
```

---

## 7. OpenAI-Compatible API (`/compat/openai/v1/*`, Opt-In)

Enable with `grokbot-link serve --openai-compat` (or `GROKBOT_LINK_OPENAI_COMPAT=1`) to connect any OpenAI SDK, LangChain pipeline, Open WebUI, Continue, or Zed directly to your Grok Bots. When disabled (the default), requests to `/compat/openai/v1/*` return `404 api/compat-disabled`.

### 7.1 Endpoints & Model Naming

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/compat/openai/v1/models` | `read` | Lists every authorized target as `grokbot/bot/<id>` (and `grokbot/bot/<name>`) and `grokbot/group/<id>` |
| `POST` | `/compat/openai/v1/chat/completions` | `message` | Dispatches a chat completion to `grokbot/bot/<id\|name>` or `grokbot/group/<id\|name>`. Supports `stream: false` (JSON response) and `stream: true` (`chat.completion.chunk` SSE ending in `data: [DONE]\n\n`) |

- **Custom response headers:** Every response includes `x-grokbot-run-id: <runId>` and `x-grokbot-status: <status>`.
- **Multimodal safety:** Supports `image_url` entries using `data:<mime>;base64,...` data URIs. Remote `http(s)://` image URLs are strictly rejected (`400 api/ssrf-blocked`).
- **`waiting_human` handling:** If the target run pauses for human input, the response cleanly surfaces a structured pause notice with `actionId` and `grokbot://` deep link rather than hanging indefinitely.

### 7.2 OpenAI SDK & `curl` Examples

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:17840/compat/openai/v1",
    api_key="gb_live_<keyId8hex>_<secret>",
)

stream = client.chat.completions.create(
    model="grokbot/bot/X-Scout",
    messages=[{"role": "user", "content": "What are the top AI infra discussions on X today?"}],
    stream=True,
)
for chunk in stream:
    delta = chunk.choices[0].delta.content
    if delta:
        print(delta, end="", flush=True)
```

```bash
curl -sS -X POST http://127.0.0.1:17840/compat/openai/v1/chat/completions \
  -H "Authorization: Bearer $GROKBOT_LINK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "grokbot/bot/Researcher",
    "messages": [{"role": "user", "content": "Give a 3-bullet summary of Apache-2.0 patent clauses."}],
    "stream": false
  }'
```

---

## 8. Complete Error Code Catalog

All REST and MCP errors share one canonical JSON envelope:

```json
{
  "error": {
    "code": "quota/blocked",
    "message": "Weekly quota at 92.4% (threshold 90%). Non-critical dispatch blocked by QuotaGuard. Resets in ~18.5h.",
    "details": {
      "budgetStatus": "blocked",
      "percentUsed": 92.4,
      "remainingPercent": 7.6,
      "hoursUntilReset": 18.5,
      "wouldRefuseSend": false
    }
  }
}
```

> **Automatic Secret Redaction (`sanitizeErrorMessage()`):** Before any error leaves the control plane, `src/core/errors.ts` strips stack traces, redacts `Bearer`/`Basic` tokens, `gb_live_*`, `crsr_*`, `whsec_*`, `xai-*`, `sk-*`, `ghp_*`, URL credentials, query secrets, and replaces absolute POSIX/Windows file paths with `<path>`.

### 8.1 Request, Security & Rate-Limit Errors (`api/*`)

| Error Code | HTTP | Retryable | Meaning & Remediation |
| :--- | :---: | :---: | :--- |
| `api/bad-request` | `400` | No | Missing or invalid parameter; inspect `error.message` and `details` |
| `api/invalid-json` | `400` | No | Malformed JSON request body |
| `api/ssrf-blocked` | `400` | No | Remote `http(s)://` URL passed to attachment upload or non-HTTPS/private IP passed to outbound webhook |
| `api/token-in-query` | `401` | No | Bearer token supplied via URL query string; move token to `Authorization: Bearer ...` header |
| `api/origin-forbidden` | `403` | No | Request included a browser `Origin` header (blocked to stop cross-site local calls) |
| `api/host-forbidden` | `403` | No | Non-loopback `Host` header sent to a loopback-bound server (DNS-rebinding defense) |
| `api/action-not-permitted` | `403` | No | Attempted to answer a `waiting_human` card where `canRespondViaApi: false` (e.g. `secret`, `browser_hold`, or privacy approval); open `grokbot://` deep link in `Grok Bot.app` |
| `api/forbidden-secret-path` | `403` | No | Path matched the hardcoded credential blacklist (`sand-secrets.json`, `Cookies`, `Local Storage`, `*.token`, etc.) |
| `api/compat-disabled` | `404` | No | Called `/compat/openai/v1/*` while opt-in OpenAI compatibility is disabled; start with `--openai-compat` or `GROKBOT_LINK_OPENAI_COMPAT=1` |
| `api/idempotency-conflict` | `409` | No | `Idempotency-Key` reused with a different SHA-256 request payload fingerprint; use a new key |
| `api/payload-too-large` | `413` | No | Single upload exceeded `32 MiB` or webhook callback exceeded `256 KiB` |
| `api/rate-limited` | `429` | Yes | Exceeded per-token sliding-window rate limit (`120 req/min` default) |
| `api/concurrent-run-limit` | `429` | Yes | Exceeded per-token active run limit (`4` default); wait for an active run to settle |
| `api/sse-connection-limit` | `429` | Yes | Global SSE lease pool (`64` default) full; close idle streams or use `baton wait --mode any` |
| `api/payload-budget-exceeded` | `429` | Yes | Global `128 MiB` in-flight body memory cap temporarily saturated |
| `api/cancelled` | *(Run)* | No | Run stopped explicitly via `cancel_run` / `POST /v1/runs/:runId/cancel` |
| `api/host-restarted` | *(Run)* | Yes | Run was active when the local daemon restarted and could not be reconciled as completed |

### 8.2 Authentication & Authorization Errors (`auth/*`)

| Error Code | HTTP | Retryable | Meaning & Remediation |
| :--- | :---: | :---: | :--- |
| `auth/unauthorized` | `401` | No | Missing or invalid `gb_live_*` Bearer token |
| `auth/token-expired` | `401` | No | Bearer token passed its expiration timestamp; mint a new token via `grokbot-link token create` |
| `auth/token-revoked` | `401` | No | Bearer token was revoked (also terminates active SSE streams) |
| `auth/forbidden` | `403` | No | Valid token lacks required scope (`read`, `message`, `event:ingest`, `memory:write`, `approval`, `team:manage`) |
| `auth/high-risk-confirm-required` | `400`/`403` | No | Minting or upgrading a token with `approval` or `team:manage` scope requires explicit `confirmHighRisk: true` |

### 8.3 Run, Resource, Memory, Transport & Quota Errors

| Error Code | HTTP | Retryable | Meaning & Remediation |
| :--- | :---: | :---: | :--- |
| `run/not-found` | `404` | No | Unknown `runId` or unauthorized target |
| `run/stale-action` | `409` | No | `actionId` in `respond` does not match the current `pendingAction.actionId` (already answered or superseded) |
| `run/not-waiting` | `409` | No | Called `respond` on a run whose status is not `waiting_human` |
| `run/invalid-transition` | `409` | No | Attempted an illegal run state transition (including stale L2 `leaseGeneration` submission) |
| `bot/not-found` | `404` | No | Unknown Bot ID/name, or unauthorized private Bot (intentionally `404` for stealth) |
| `group/not-found` | `404` | No | Unknown native or virtual group ID/name |
| `file/not-found` | `404` | No | Expired, evicted, or unauthorized `fileRef` (`file_<16hex>`) |
| `memory/not-found` | `404` | No | Unknown `entryId` (`mem_<16hex>`) in requested scope |
| `memory/secret-rejected` | `400` | No | `looksSecret()` detected an API key, password, or bearer token in memory text |
| `memory/readd-blocked` | `409` | No | Entry matches a fact deleted within the last 14 days (`>= 0.8` token containment) |
| `memory/limit-exceeded` | `400` | No | Exceeded entry (`300` chars), topic (`16k` chars / `40` topics), or scope (`4k`/`8k`/`12k`) cap |
| `webhook/not-found` | `404` | No | Unknown Routine Webhook alias; register with `grokbot-link webhook add` |
| `webhook/dispatch-failed` | `502` | Yes | Outbound Routine Webhook POST failed (HTTP 4xx/5xx or network error); run transitioned immediately to `failed` |
| `transport/unavailable` | `503` | Yes | Requested transport layer is unconfigured or unavailable (e.g., missing `XAI_API_KEY` or unconfigured bot webhook); run `grokbot-link doctor` |
| `quota/blocked` | `429` | No | Weekly Grok Bot quota hit `blockNonCriticalAtPercent` (`90%`), `wouldRefuseSend: true`, or L3 `x_search` exceeded `maxXSearchSpendUsdPerDay` (`$2.00/day`) |
| `not_found` | `404` | No | Unknown route or generic missing resource |
| `internal/error` | `500` | Yes | Unexpected internal failure (details redacted from public response) |

---

*Licensed under the [Apache License 2.0](../LICENSE) · Repository: [`euanformoney/grokbot-link`](https://github.com/euanformoney/grokbot-link)*
