# Migration Guide to `grokbot-link`

**`grokbot-link`** is an open-source (**Apache-2.0**), zero-dependency CLI and Model Context Protocol (MCP) control plane for **Grok Bot** (`github.com/euanformoney/grokbot-link`). This guide provides exact, side-by-side migration paths from **`TheSethRose/grokbot-bridge`**, **`rthomas24/grok-bot-mcp`**, **`kinopeee/grokbot-mcp-bridge`**, **`ZensHQ/call-grokbot`**, and legacy **`grokbot-mcp`** — replacing fragile single-transport hacks with **0ms local `.kblob` reads**, **0 app restarts**, **0 open CDP debug ports**, **0 focus steals**, and **100% immunity to `SAND_AWAY_PARK`**.

> **Related Docs:** [API & MCP Reference](./API.md) · [CLI Reference](./CLI.md) · [Webhooks Guide](./WEBHOOKS.md) · [Security Model](./SECURITY.md) · [Architecture](./ARCHITECTURE.md)

---

## 1. Master Side-by-Side Comparison Matrix

| Dimension | **`grokbot-link`** | `TheSethRose/grokbot-bridge` | `rthomas24/grok-bot-mcp` | `kinopeee/grokbot-mcp-bridge` | `ZensHQ/call-grokbot` | Legacy `grokbot-mcp` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **License & Runtime Deps** | **Apache-2.0 · `0` runtime deps** (Node `>=22.13`) | MIT · `0` runtime deps (Node 22+) | MIT · `0` runtime deps (Node 18+) | MIT · Python / FastAPI / Fly.io | MIT · Node + `@modelcontextprotocol/sdk` | Private local prototype (`0` deps) |
| **Primary Transport** | **Control Plane + L0–L5 Auto-Router** | Electron CDP `127.0.0.1:9333` + React Fiber | macOS JXA AX / Win PowerShell UIA | Fly.io Cloud Webhook + Callback | Undocumented backend RPCs | Local `.kblob` + Chinese-only `cua-driver` AX |
| **Zero App Restart** | **Yes (`0` restarts)** | **No** (kills & restarts app on first call) | Partial (restarts on Win / BG flag) | Yes (cloud-only) | Yes (headless) | Yes |
| **Zero Open Debug Ports** | **Yes (`0` TCP ports)** | **No** (unauthenticated `127.0.0.1:9333`) | Yes | Yes | Yes | Yes |
| **Zero Window Focus Stealing** | **Strict Yes** (hard-blocked) | **No** (`open -a` steals focus on macOS) | **No** (`send()` falls back to `activate()` + `Cmd+V`) | Yes | Yes | Yes (but breaks when minimized/locked) |
| **Survives `SAND_AWAY_PARK` (10m Sleep)** | **Yes (100% immune)** | **No** (`routines`/`update`/`delete` fail) | Partial (needs Chromium flags) | Yes | Yes | Reads only (AX fails when parked/locked) |
| **Durable `runId` / SSE / Idempotency** | **Yes** (SQLite WAL + `Last-Event-ID` + SHA-256 `Idempotency-Key`) | No (stateless; Stop leaves no trace) | No (global serial lock; 2s polling) | Partial (SQLite `run_id`, single webhook, stuck-pending bug `#18`) | Local cursor receipt only | No |
| **Early-ACK & 4,000-Char Truncation Immunity** | **Yes** (Dropbox `.done` + untruncated L0) | No (`settleMs=8s` early-ACK trap; 133MB Base64 CDP bloat) | No (`quiet_seconds=12s` polling) | Yes (explicit callback, `256 KiB` cap) | Partial (`earlierReplies` split) | No (`4,000`-char cap + `1.5s` settle trap) |
| **MCP & Protocol Surfaces** | **23+3 tools · `stdio` + Streamable HTTP `/mcp` + REST + SSE + OpenAI `/compat/openai/v1/*`** | 12 tools (`stdio` only) | 8 tools (`stdio` only) | 8 tools (remote HTTP/SSE only) | 4 tools (`stdio` only) | 11 tools (`stdio` only) |
| **Grok Bot Superpowers** | **Dual-mode X search, 0ms Quota Guard, 3-scope Memory, Event Ledger, `baton` racing, `fleet`** | Usage, routines (prompt hack), files | Usage (UI scrape), `answer_choice` | Single webhook callback | Multi-client plugins (`agy`) | Basic read + misconfigured `whsec_` webhook |

---

## 2. Universal 60-Second Pre-Migration Prep

Before switching any existing client, verify your environment read-only without touching Grok Bot's window or secrets:

```bash
# 1. Confirm Node.js >= 22.13.0
node -v

# 2. Run zero-touch read-only diagnostic (0 restarts, 0 focus steals, 0 secret reads)
npx -y grokbot-link doctor --json

# 3. Verify 0ms local persistence reads
npx -y grokbot-link bots --json
npx -y grokbot-link usage --json
npx -y grokbot-link routines --json
```

> **Never copy `sand-secrets.json`, `Cookies`, `Local Storage`, or `local-exec-daemon-credential.json`.** `grokbot-link` hard-blacklists all Grok Bot credential storage and never needs them.

---

## 3. Migrating from `TheSethRose/grokbot-bridge`

### 3.1 Why Migrate (All 8 Hard Flaws Eliminated)
1. **Close the unauthenticated `127.0.0.1:9333` CDP port:** Stop leaving Electron's remote debugging port exposed to every local process.
2. **Zero `open -a` app kills or focus steals:** `grokbot-link` never restarts `Grok Bot.app` or interrupts macOS dictation/typing.
3. **Immune to Squirrel auto-updates:** No hardcoded React Fiber traversal (`.sand-agent-item[data-agent-id]`) that bricks on `1.11.x` overlays or `1.15.1 → 1.17.0` updates.
4. **Immune to `SAND_AWAY_PARK`:** L0 reads all Routines in `0ms` and L1 runs Routines in the cloud even when Grok Bot has been idle in the background for hours.
5. **Fixes `Stop` trace loss:** `grokbot_cancel_run` persists `stopped` (`api/cancelled`) in SQLite WAL so subsequent `wait` calls settle immediately instead of hanging 1800s.
6. **Fixes Early-ACK false completion & 133MB Base64 IPC bloat:** Uses L1 Local-Host Dropbox (`.done` sentinel) and staged `fileRef` streams instead of Base64-in-CDP-eval strings.
7. **Adds Weekly Quota Guard:** Automatically warns at `75%` and blocks runaway loops at `90%` / `wouldRefuseSend: true`.
8. **Adds full Control Plane:** Durable `runId`, scoped `Idempotency-Key`, SSE + `Last-Event-ID`, Streamable HTTP `/mcp`, OpenAI-compat API, 3-scope Markdown memory, and prompt-injection quarantine.

### 3.2 Step-by-Step Switchover

1. **Close the open `9333` CDP debug port left by `grokbot-bridge`:**
   ```bash
   # Run grokbot-bridge's restore command once to remove --remote-debugging-port=9333
   grokbot restore

   # Confirm port 9333 is closed via grokbot-link doctor
   npx -y grokbot-link doctor --json | jq '.checks[] | select(.id | contains("cdp"))'
   ```
2. **Register `grokbot-link` in your MCP client** (replace the `grokbot-bridge` entry):
   ```bash
   # Claude Code / Codex / Antigravity
   npx -y grokbot-link init --client claude --write      # or: antigravity | codex | cursor
   ```
3. **Register L1 Routine Webhooks for Bots you send tasks to** (replaces CDP prompt injection with zero-focus cloud execution):
   ```bash
   grokbot-link webhook add researcher \
     --url "https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>" \
     --key "crsr_<YOUR_KEY>" \
     --bot "Researcher"
   ```

### 3.3 Exact Tool & CLI Mapping (`grokbot-bridge` → `grokbot-link`)

| `TheSethRose/grokbot-bridge` | `grokbot-link` MCP Tool | `grokbot-link` CLI Equivalent | Key Upgrade |
| :--- | :--- | :--- | :--- |
| `list_bots` / `grokbot list` | `grokbot_list_bots` | `grokbot-link bots --json` | `0ms` L0 cache; zero 6-WS probe storm |
| `ask` / `send` | `grokbot_send_to_bot` | `grokbot-link send --bot <name> --text "..."` | Durable `runId`, `Idempotency-Key`, Quota Guard |
| `wait` / `watch --json` | `grokbot_get_run` | `grokbot-link baton wait <runId...> --mode any\|all` | Zero-polling SSE + `Last-Event-ID` + Git diff proof |
| `read` | `grokbot_read_history` | `grokbot-link baton history --bot <name>` | Full untruncated L0 read + optional `includeToolCalls: true` |
| `stop` | `grokbot_cancel_run` | `grokbot-link baton cancel <runId>` | Persisted in SQLite so waiters never hang |
| `download` | `grokbot_read_file` / `grokbot_daemon_bridge` | `GET /v1/files/:fileRef` | Auth-scoped `fileRef` + Dropbox; no 133MB Base64 CDP spike |
| `routines` | `grokbot_list_routines` / `grokbot_trigger_webhook` | `grokbot-link routines --json` | Works during `SAND_AWAY_PARK`; zero quota burn to list/trigger |
| `usage` | `grokbot_usage` | `grokbot-link usage --json` | `0ms` L0 read + automatic Quota Guard circuit-breaker |
| `create/update/delete_bot` | `grokbot_bot_lifecycle` | `grokbot-link fleet plan` | `confirmName` guard + Main Bot protection |
| `status` | `grokbot_health` / `grokbot_capabilities` | `grokbot-link doctor` | Full security, Squirrel update & daemon audit |

### 3.4 Critical Script Update: Exit Code Semantic Change

> **Watch out when migrating shell scripts!** `grokbot-bridge` uses exit `2` for timeout and `3` for `needs_input`. `grokbot-link` aligns with DS-Bot and GNU `timeout` conventions:

| Condition | `TheSethRose/grokbot-bridge` | `grokbot-link` (`baton wait`) |
| :--- | :---: | :---: |
| Completed cleanly | `0` | **`0`** |
| Needs human input (`waiting_human`) | `3` | **`2`** |
| Failed / Stopped / Quota-blocked | `1` | **`3`** |
| Timed out (safe to re-run `wait`) | `2` | **`124`** |
| Usage / Auth / Transport error | `1` | **`1`** |

---

## 4. Migrating from `rthomas24/grok-bot-mcp`

### 4.1 What Improves Immediately
- **Zero macOS focus stealing or clipboard overwrite:** Eliminates `rthomas24`'s `send()` fallback to `Application("Grok Bot").activate()` + `Cmd+V` paste (which steals focus and clobbers your clipboard).
- **Zero 2-second Accessibility polling:** Replaced by `0ms` `.kblob` reads, `fs.watch`, and push SSE (`Last-Event-ID`).
- **True parallel multi-bot execution:** Removes the global serial `serial()` UI queue; run multiple cloud Bots concurrently and race them with `baton wait --mode any`.
- **Full platform coverage:** Adds Linux support, Routines, files/`fileRef`, dual-mode X search (`grokbot_search_x`), 3-scope Markdown memory, event ledger, Streamable HTTP `/mcp`, and OpenAI compatibility.

### 4.2 Exact Tool Mapping (`rthomas24/grok-bot-mcp` → `grokbot-link`)

| `rthomas24/grok-bot-mcp` | `grokbot-link` MCP Tool | Notes |
| :--- | :--- | :--- |
| `list_agents` | `grokbot_list_bots` | `0ms` L0 `.kblob` read (zero JXA/PowerShell tree walk) |
| `read_messages` | `grokbot_read_history` | Untruncated history + `fileRef` attachment handles + optional `includeToolCalls` |
| `send_message` | `grokbot_send_to_bot` | Async or `waitSeconds` (`0..300`), `Idempotency-Key`, Quota Guard, zero `activate()` |
| `answer_choice` | `grokbot_permission_inbox` + `grokbot_respond_run` | Explicit `actionId` optimistic lock + honest `canRespondViaApi` / `grokbot://` deep links |
| `plan_usage` | `grokbot_usage` | `0ms` read from `weekly-usage.cache` (no UI menu scraping!) |
| `app_status` | `grokbot_health` (`grokbot-link doctor`) | Includes daemon PID, Squirrel staged update, and L0–L5 matrix |
| `run_in_background` / `restart_app` | *(No longer needed)* | L0 + L1 + L3 work natively in background without restarting Grok Bot |

### 4.3 Client Config Replacement (Claude Code / Cursor / VS Code)

```bash
# Claude Code: remove old server and add grokbot-link
claude mcp remove grok-bot
claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp

# Cursor: update ~/.cursor/mcp.json (or run `grokbot-link init --client cursor --write`)
```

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

---

## 5. Migrating from `kinopeee/grokbot-mcp-bridge`

`kinopeee/grokbot-mcp-bridge` pioneered the official Routine Webhook (`Bearer crsr_...`) + callback pattern over Fly.io. **`grokbot-link` is directly wire-compatible with your existing `crsr_...` Routine Webhooks**, while removing mandatory cloud hosting for local work and fixing major operational gaps.

### 5.1 What Improves Immediately
- **Local-first (no mandatory Fly.io deployment):** Run everything locally on `127.0.0.1:17840` using Local-Host Dropbox (`.done` sentinel via `local-exec-daemon`) or zero-setup L0 `fs.watch` sync — **and** keep optional `callbackBaseUrl` (Cloudflare Tunnel / Tailscale Funnel / Fly relay) whenever you want true 24/7 lid-closed completion.
- **Unlimited multi-bot webhook aliases:** Route to dozens of Bots/Routines from one control plane instead of one hardcoded global `GROKBOT_WEBHOOK_URL`.
- **Fixes `kinopeee` Issue `#18` (stuck `pending` runs):** If an outbound webhook `POST` fails (network, `401`, `429`), `grokbot-link` immediately marks the SQLite run `failed` instead of leaving it stuck `pending` for 1 hour.
- **Adds full Grok Bot ecosystem:** `0ms` L0 reads (bots, transcripts, routines, weekly quota, HITL inbox), L3 fast X search, 3-scope Markdown memory, `baton` racing + Git diff proof, Quota Guard, and OpenAI compatibility.

### 5.2 Direct Credential Reuse (`kinopeee` env → `grokbot-link`)

| `kinopeee/grokbot-mcp-bridge` Env Var | `grokbot-link` Equivalent | Notes |
| :--- | :--- | :--- |
| `GROKBOT_WEBHOOK_URL` (`https://api2.cursor.sh/automations/webhook/...`) | `grokbot-link webhook add <alias> --url ...` | Exact same official Routine Webhook URL |
| `GROKBOT_WEBHOOK_TOKEN` (`crsr_...`) | `--key "crsr_..."` (`authMode: "bearer"`, default) | Exact same `Authorization: Bearer crsr_...` header |
| `BRIDGE_BASE_URL` (Fly.io HTTPS URL) | `--callback-base-url "https://..."` *(optional)* | Only needed for 24/7 lid-closed HTTPS callback relay; optional when using Local-Host Dropbox |
| `BRIDGE_API_KEY` | `grokbot-link token create` (`gb_live_*`, `scrypt` hashed) | Upgrade from static shared key to scoped `scrypt` tokens |

```bash
# Migrate your existing kinopeee Routine Webhook in one command
grokbot-link webhook add main-routine \
  --url "$GROKBOT_WEBHOOK_URL" \
  --key "$GROKBOT_WEBHOOK_TOKEN" \
  --bot "Researcher"
```

### 5.3 Exact Tool Mapping (`kinopeee` → `grokbot-link`)

| `kinopeee/grokbot-mcp-bridge` | `grokbot-link` Equivalent |
| :--- | :--- |
| `bridge_status` | `grokbot_health` + `grokbot_capabilities` |
| `ask_grokbot` | `grokbot_trigger_webhook` / `grokbot_send_to_bot` |
| `get_grokbot_run` | `grokbot_get_run` |
| `wait_for_grokbot_answer` | `grokbot_send_to_bot({ waitSeconds })` or `grokbot-link baton wait <runId>` |
| `cancel_run` | `grokbot_cancel_run` |
| `list_grokbot_runs` | `GET /v1/runs` |
| `list_grokbot_event` / `get_grokbot_event` | `grokbot_emit_event` + `GET /v1/events/stream` |

> **Routine prompt tip:** Update your Routine's footer with the dual Dropbox + `callback_url` template in [`docs/WEBHOOKS.md`](./WEBHOOKS.md#4-copy-paste-routine-dropbox-instruction-template) (or [`examples/x-search-routine-prompt.md`](../examples/x-search-routine-prompt.md)) so results larger than `256 KiB` write untruncated via Dropbox while still supporting HTTPS callbacks when your laptop is asleep.

---

## 6. Migrating from `ZensHQ/call-grokbot`

### 6.1 What Improves Immediately
- **Zero dependency on undocumented private RPCs:** Eliminates the risk of sudden `403` / account-session breakage by sticking strictly to documented local persistence (L0), official Routine Webhooks (L1), and official xAI `x_search` API (L3).
- **23+3 tools instead of 4:** Upgrades from `list` / `ask` / `check` / `interrupt` to full DS-Bot control-plane parity + X search, Quota Guard, Routines, HITL inbox, 3-scope Markdown memory, Event Ledger, Streamable HTTP `/mcp`, and OpenAI compatibility.
- **Same first-class multi-client DX:** Preserves first-class **Google Antigravity (`agy mcp add`)**, **Claude Code**, **OpenAI Codex**, and `doctor` ergonomics — with zero runtime npm dependencies.

### 6.2 Exact Tool & CLI Mapping (`call-grokbot` → `grokbot-link`)

| `ZensHQ/call-grokbot` | `grokbot-link` MCP Tool | `grokbot-link` CLI Equivalent |
| :--- | :--- | :--- |
| `list` | `grokbot_list_bots` | `grokbot-link bots --json` |
| `ask` | `grokbot_send_to_bot` | `grokbot-link send --bot <name> --text "..."` |
| `check` | `grokbot_get_run` / `grokbot_read_history` | `grokbot-link baton wait <runId>` / `baton status <runId>` |
| `interrupt` | `grokbot_cancel_run` | `grokbot-link baton cancel <runId>` |
| `call-grokbot doctor` | `grokbot_health` | `grokbot-link doctor` |
| `call-grokbot login` / `auth` | *(Not required)* | Zero browser login or session token extraction required |

### 6.3 Multi-Client Switchover Commands

```bash
# Google Antigravity
agy mcp add grokbot-link -- npx -y grokbot-link mcp

# Claude Code
claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp

# OpenAI Codex
codex mcp add grokbot-link -- npx -y grokbot-link mcp
```

For Codex, set `tool_timeout_sec = 900` under `[mcp_servers.grokbot-link]` in `~/.codex/config.toml` for deep research runs (or use `grokbot-link baton wait` asynchronously so MCP calls return immediately).

---

## 7. Migrating from Legacy `grokbot-mcp` (Local `v0.1.0` Prototype)

If you previously ran the local prototype at `~/Code/channels/grokbot-mcp` (`bin/grokbot-mcp.mjs`), `grokbot-link` is its direct production successor — preserving `.kblob` reads, `fs.watch`, and strict zero-focus-stealing while fixing **four critical prototype limitations**:

### 7.1 Four Critical Fixes Over Legacy `grokbot-mcp`

1. **Fixes the `401 Unauthorized` Routine Webhook Auth Bug:**
   - Legacy `grokbot-mcp` (`src/webhooks.mjs`) signed Routine Webhooks with Standard Webhooks (`whsec_` + `webhook-signature: v1,...`), which actually belongs to **Enterprise Inference Hooks** — causing `401 Unauthorized` on `api2.cursor.sh/automations/webhook/*`.
   - `grokbot-link` defaults Routine Webhooks to **`authMode: "bearer"` (`Authorization: Bearer crsr_<key>`)**, while still offering explicit `authMode: "standard-webhooks"` and `authMode: "hmac-hex"` profiles when needed (see [`docs/WEBHOOKS.md`](./WEBHOOKS.md)).
2. **Eliminates the 4,000-Char Truncation Cap & 1.5s Early-ACK Trap:**
   - Legacy `persistence.mjs` hard-truncated transcripts at 4,000 characters and settled `wait_reply` 1.5s after the first interim assistant bubble.
   - `grokbot-link` returns full untruncated transcripts from L0 and settles structured L1 tasks strictly on the atomic Dropbox `.done` sentinel or callback token.
3. **Replaces Chinese-Only `cua-driver` AX Selectors & `pbcopy` Clipboard Clobbering:**
   - Legacy `src/cua.mjs` depended on Chinese labels (`提示词`, `发送`, `新建 Bot`) and `pbcopy` + `Cmd+V` fallback, breaking on English macOS and overwriting user clipboards.
   - `grokbot-link` routes sends through L1 official webhooks (zero GUI, works when minimized/locked/multi-Space), with emergency L5 rebuilt as multi-locale EN/ZH pure-background AX that hard-blocks `pbcopy` and `foreground`.
4. **Upgrades Stateless `stdio` to Full Unified Control Plane:**
   - Adds SQLite WAL `runId` state machine, SSE + `Last-Event-ID`, `Idempotency-Key`, Weekly Quota Guard, Prompt-Injection Quarantine, 3-scope Markdown memory, Event Ledger, Streamable HTTP `/mcp`, OpenAI-compat API, `baton` racing, `fleet`, and `top`.

### 7.2 Exact Tool Mapping (Legacy `grokbot-mcp` → `grokbot-link`)

| Legacy `grokbot-mcp` Tool | `grokbot-link` MCP Tool | Key Change |
| :--- | :--- | :--- |
| `grokbot_health` | `grokbot_health` + `grokbot_capabilities` | Adds SQLite WAL, Quota Guard, Squirrel marker & `9333` CDP scan |
| `grokbot_list_bots` | `grokbot_list_bots` | Adds active run counts, capabilities & mapped webhook aliases |
| `grokbot_read_history` | `grokbot_read_history` | Removes 4,000-char hard truncation; adds `fileRef` & `includeToolCalls` |
| `grokbot_list_automations` | `grokbot_list_routines` | Richer trigger/schedule metadata + `viewerCapabilities` |
| `grokbot_send_message` | `grokbot_send_to_bot` | Routes via L1 official webhook + durable `runId` (zero GUI / zero `pbcopy`) |
| `grokbot_wait_reply` | `grokbot_get_run` / `grokbot-link baton wait` | Zero-polling SSE + Dropbox `.done` immunity to Early-ACK |
| `grokbot_list_webhooks` | `GET /v1/webhooks` / `grokbot-link webhook list` | Secrets always redacted; stored in `0600` `~/.grokbot-link/webhooks.json` |
| `grokbot_trigger_webhook` | `grokbot_trigger_webhook` | Fixed to official **`Authorization: Bearer crsr_<key>`** default |
| `grokbot_create_bot` | `grokbot_bot_lifecycle({ action: "create" })` | Plus `inspect`, `export_template`, `update`, `delete` (`confirmName` guard) |
| `grokbot_open_bot` / `grokbot_inspect_ui` | *(Replaced by L0 + L1 zero-UI architecture)* | No need to open or inspect UI windows for normal reads or sends |

### 7.3 Converting Legacy `webhooks.json` (`whsec_` → `Bearer crsr_`)

Old legacy config (`~/Agents/grokbot/bots/grokbot-mcp/webhooks.json` — caused `401` on Routine Webhooks):

```json
{
  "researcher": {
    "url": "https://api2.cursor.sh/automations/webhook/auto_01J...",
    "secret": "whsec_..."
  }
}
```

New `grokbot-link` config (`~/.grokbot-link/webhooks.json`, `0600`, or see [`examples/webhooks.example.json`](../examples/webhooks.example.json)):

```bash
# Re-copy the Routine's `crsr_...` Key from Grok Bot → Routine → Webhook
grokbot-link webhook add researcher \
  --url "https://api2.cursor.sh/automations/webhook/auto_01J..." \
  --key "crsr_<YOUR_ROUTINE_KEY>" \
  --bot "Researcher"
```

---

## 8. Post-Migration Verification & Rollback Checklist

After updating your MCP client configuration and reloading your client, run this safe read-only verification sequence:

```bash
# 1. Confirm healthy persistence, 0 open CDP ports, valid webhooks, and 0600 perms
grokbot-link doctor

# 2. Confirm 0ms L0 reads match your expected Bot & Routine counts
grokbot-link bots --json | jq 'length'
grokbot-link routines --json | jq '.total'
grokbot-link usage --json

# 3. Confirm pending HITL approvals are visible with grokbot:// deep links
grokbot-link inbox --json
```

**Zero-risk rollback:** `grokbot-link` stores all of its own state strictly under `~/.grokbot-link/` and never mutates Grok Bot's persistence files or credentials. If you ever need to pause or roll back, simply restore the previous MCP server entry in your client config — nothing inside `Grok Bot.app` or `sand-client-persistence/` was altered.

---

*Licensed under the [Apache License 2.0](../LICENSE) · Repository: [`euanformoney/grokbot-link`](https://github.com/euanformoney/grokbot-link)*
