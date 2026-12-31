# `grokbot-link` CLI Reference

**`grokbot-link`** (short alias **`gblink`**) is an open-source (**Apache-2.0**), zero-dependency Node.js (`>=22.13.0`) command-line interface and local control plane for **Grok Bot** (`github.com/euanformoney/grokbot-link`). Every read command executes directly against local `.kblob`/`.blob` persistence in **`<15ms`** with **0 app restarts**, **0 open CDP debug ports**, **0 macOS window focus steals**, and **100% immunity to `SAND_AWAY_PARK`**.

> **Related Docs:** [API & MCP Reference](./API.md) · [Architecture](./ARCHITECTURE.md) · [Webhooks Guide](./WEBHOOKS.md) · [Security Model](./SECURITY.md) · [Migration Guide](./MIGRATION.md)

---

## 1. Installation & Binary Entrypoints

```bash
# Run without installing (<150ms cold start, zero runtime npm dependencies)
npx -y grokbot-link doctor

# Or install globally to get both `grokbot-link` and short alias `gblink`
npm install -g grokbot-link
gblink doctor --json
```

### Command Overview Matrix

| Command | Primary Layer | Needs Running Daemon? | Purpose |
| :--- | :---: | :---: | :--- |
| `doctor` | L0 + Local Config | No | Dry-run read-only health, security (`9333` CDP scan), Squirrel update, and webhook format audit |
| `init` | Local Setup | No | Auto-configure Antigravity, Claude Code, Codex, or Cursor + mint initial `0600` Bearer token |
| `token` | Auth Store | No | Create, list, and revoke `scrypt`-hashed `gb_live_*` scoped Bearer tokens |
| `webhook` | L1 Config | No | Register, list, and remove `Bearer crsr_...` Routine Webhook aliases |
| `service` | OS Daemon | No | Print zero-focus macOS `LaunchAgent` plist or Linux `systemd` user unit for `serve` |
| `serve` | Control Plane | Starts Daemon | Run the loopback HTTP + SSE + Streamable HTTP `/mcp` (+ optional OpenAI-compat) server |
| `mcp` | MCP `stdio` | Auto-Starts | Thin zero-dep JSON-RPC `stdio` bridge for Antigravity, Claude Code, Codex, and Cursor |
| `baton` (`send`, `wait`) | REST + SSE | Yes | Zero-polling async dispatch, multi-run racing (`--mode any\|all`), Git diff proof, exit codes `0/2/3/124/1` |
| `bots` | L0 (`0ms`) | No | List bots, unread/busy/HITL states, and configured webhook aliases |
| `routines` | L0 (`0ms`) | No | List all scheduled and webhook Routines (works even during `SAND_AWAY_PARK`) |
| `usage` | L0 (`0ms`) | No | Inspect shared weekly Grok Bot plan quota, reset countdown, and Quota Guard status |
| `inbox` | L0 (`0ms`) | No | List pending human-in-the-loop (HITL) permission & widget cards with `grokbot://` deep links |
| `trace` | L0 (`0ms`) | No | Inspect bot-to-bot (`fromAgent` → `toAgent`) cloud handoff graph and recent handoffs |
| `search-x` | L3 / L1 | Auto / Direct | Dual-mode X (Twitter) intelligence (`fast` via xAI `x_search` API or `deep` via cloud Bot) |
| `memory` | Control Plane | Optional | Read, add, edit, or delete 3-scope Markdown memory (`bot` / `group` / `team`) |
| `events` | Control Plane | Yes | Emit untrusted external events (`--dry-run` supported) or tail global SSE stream |
| `groups` | Control Plane | Optional | List or manage local virtual multi-bot groups |
| `fleet` | L0 + Declarative | No | Terraform-style Fleet-as-Code `plan` and `export` against `grokbot.yaml` |
| `top` | L0 + Control Plane | Optional | Zero-dependency ANSI live telemetry dashboard (quota bar, active runs, L0–L5 matrix, inbox, trace) |

---

## 2. Global Flags, Environment Variables & Local Paths

### 2.1 Global Flags

| Flag | Description |
| :--- | :--- |
| `--json` | Emit deterministic machine-readable JSON to `stdout` (ideal for scripts, CI, and AI agents) |
| `--endpoint <url>` | Override control-plane base URL (default: auto-discover `~/.grokbot-link/api-endpoint.json`) |
| `--token-file <path>` | Path to a file containing a `gb_live_*` Bearer token (plain trimmed text or JSON `{ "token": "..." }`) |
| `--help`, `-h` | Show command synopsis and flags |
| `--version`, `-v` | Print installed `grokbot-link` version |

### 2.2 Client Discovery Priority (Endpoint & Token)

To avoid colliding with the hardcoded secret blacklist (`*.token` and `*-credential.json` in `src/core/config.ts`), `grokbot-link` resolves client credentials and endpoints in this exact order:

1. **Bearer token:** `--token-file <path>` → `GROKBOT_LINK_TOKEN` → `GROKBOT_LINK_API_TOKEN` → `~/.grokbot-link/cli-token.txt` (`0600` plain text; `client-auth.json` supported as JSON fallback).
2. **Control-plane endpoint:** `--endpoint <url>` → `GROKBOT_LINK_ENDPOINT` → `GROKBOT_LINK_API_ENDPOINT` → `~/.grokbot-link/api-endpoint.json` (loopback-only).

### 2.3 Environment Variables Reference

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GROKBOT_LINK_HOME` | `~/.grokbot-link` | Root directory for SQLite DB, config, `api-tokens.json`, `webhooks.json`, memory, and audit log |
| `GROKBOT_LINK_HOST` | `127.0.0.1` | Bind host for `grokbot-link serve` (loopback-only unless `confirmLan: true`) |
| `GROKBOT_LINK_PORT` | `17840` | Bind port for `grokbot-link serve` |
| `GROKBOT_LINK_OPENAI_COMPAT` | `false` | Set `1` or `true` to enable opt-in `/compat/openai/v1/*` endpoints on `serve` |
| `GROKBOT_LINK_TOKEN` | *(unset)* | Primary Bearer token (`gb_live_*`) for CLI / `baton` / `mcp` proxy (`GROKBOT_LINK_API_TOKEN` fallback) |
| `GROKBOT_LINK_ENDPOINT` | *(auto-discovered)* | Override control-plane HTTP URL (`GROKBOT_LINK_API_ENDPOINT` fallback) |
| `GROKBOT_DROPBOX_DIR` | `~/.grokbot-link/dropbox` | Root directory for L1 Local-Host Dropbox artifacts (`<dir>/runs/<runId>/output.json` + `.done`) |
| `GROKBOT_WEBHOOKS_FILE` | `~/.grokbot-link/webhooks.json` | Override path to `0600` Routine Webhook alias registry |
| `GROKBOT_APP_SUPPORT_DIR` | OS-specific (see below) | Override Grok Bot desktop Application Support directory |
| `GROKBOT_PERSISTENCE_DIR` | `<APP_SUPPORT>/sand-client-persistence` | Override Grok Bot `.kblob` / `.blob` persistence directory (useful for fixtures/CI) |
| `GROKBOT_USER_DIR` | `~/.grokbot` | Override Grok Bot user directory (`local-exec-daemon.json`) |
| `XAI_API_KEY` | *(unset)* | Optional xAI API key enabling L3 fast `x_search` (2–5s, zero Grok Bot weekly quota burn) |
| `XAI_API_BASE_URL` | `https://api.grok.com/v1/responses` | Override xAI Responses API endpoint |

### 2.4 Cross-Platform Default Persistence Paths

| OS | Default `GROKBOT_APP_SUPPORT_DIR` | Default `GROKBOT_PERSISTENCE_DIR` |
| :--- | :--- | :--- |
| **macOS** | `~/Library/Application Support/Grok Bot` | `~/Library/Application Support/Grok Bot/sand-client-persistence` |
| **Linux** | `${XDG_CONFIG_HOME:-~/.config}/Grok Bot` | `${XDG_CONFIG_HOME:-~/.config}/Grok Bot/sand-client-persistence` |
| **Windows** | `%APPDATA%\Grok Bot` | `%APPDATA%\Grok Bot\sand-client-persistence` |

### 2.5 `~/.grokbot-link/` Local State Layout

All directories are created `0700` and sensitive files are written atomically with `0600` permissions:

```text
~/.grokbot-link/
├── config.json           # Control plane host/port, Quota Guard, rate limits, xAI settings (0600)
├── control-plane.sqlite  # SQLite WAL durable Run Ledger, idempotency keys, daily x_search spend
├── api-tokens.json       # scrypt-hashed Bearer tokens & scopes (0600, never plaintext)
├── cli-token.txt         # Default local CLI Bearer token created by `init` / `token create` (0600)
├── api-endpoint.json     # Active loopback daemon discovery file (0600, removed on clean exit)
├── api-audit.jsonl       # Metadata-only redacted audit log (zero secrets / zero message bodies)
├── webhooks.json         # L1 Routine Webhook aliases (`authMode: "bearer"`, 0600)
├── groups.json           # Local virtual multi-bot group definitions
├── memory/               # 3-scope Markdown memory (`bots/`, `groups/`, `team/`, `journal.jsonl`)
├── events/               # Monthly sharded untrusted event ledger (`events-YYYY-MM.jsonl`)
├── uploads/              # Staged pre-upload binary files (30m TTL, swept on startup)
└── dropbox/runs/<runId>/ # L1 Local-Host Dropbox artifacts (`output.json` + atomic `.done` sentinel)
```

---

## 3. Deterministic Exit Codes (`0 / 2 / 3 / 124 / 1`)

`grokbot-link baton wait`, `grokbot-link wait`, and `grokbot-link send --wait` enforce an exact, 1:1 DS-Bot-compatible exit-code contract so shell pipelines, CI jobs, and coding-agent orchestrators never need to parse prose output:

| Exit Code | Meaning | When Emitted | Recommended Orchestrator Action |
| :---: | :--- | :--- | :--- |
| **`0`** | **`completed`** | Run (or all runs in `--mode all`, or winning run in `--mode any`) completed cleanly; `doctor` found no errors | Consume `outputText` / `deliverables` / `gitEvidence` |
| **`2`** | **`waiting_human`** | Run paused requiring human input (`question`, `widget`, `approval`, `secret`, or `browser_hold`) | Inspect `pendingAction`: if `canRespondViaApi: true`, call `baton respond`; otherwise surface `grokbot://` deep link to the user |
| **`3`** | **`failed` / `stopped` / `quota/blocked`** | Run failed, was cancelled (`api/cancelled`), or was refused by Weekly Quota Guard (`quota/blocked`) | Inspect `error.code` & `error.message`; do not blindly retry on `quota/blocked` |
| **`124`** | **`timed_out`** | `--timeout <sec>` elapsed before settlement (matches GNU `timeout` convention) | Safe to re-run `grokbot-link baton wait <runId>` — the run continues on the control plane |
| **`1`** | **Usage / Auth / Transport Error** | Invalid CLI flags, missing/invalid Bearer token, unreachable control plane, or `doctor` hard errors | Run `grokbot-link doctor` or verify `grokbot-link serve` and token file |

**Multi-run `--mode all` precedence:** When waiting on multiple runs simultaneously (`baton wait r1 r2 r3 --mode all`), exit priority is **`2` (`waiting_human`) > `124` (`timed_out`) > `3` (`failed`/`stopped`) > `0` (`completed`)**.

```bash
# Deterministic shell handling for baton wait
grokbot-link baton wait "$RUN_ID" --cwd . --timeout 600 --json > run-result.json
rc=$?
case "$rc" in
  0)   echo "Completed cleanly" ;;
  2)   echo "Paused waiting_human — check pendingAction in run-result.json" ;;
  3)   echo "Run failed, stopped, or quota-blocked" ;;
  124) echo "Timed out — safe to resume with another baton wait" ;;
  *)   echo "CLI/auth/transport error (exit $rc)" ;;
esac
```

---

## 4. Command-by-Command Reference

### 4.1 `doctor` — Zero-Touch Health, Security & Compatibility Diagnostics

```bash
grokbot-link doctor [--fix] [--json]
```

Defaults strictly to **read-only dry run** (never modifies Grok Bot chats, settings, or credentials; never focuses windows). Checks:
1. **Runtime:** Node.js `>=22.13.0` and `node:sqlite` availability.
2. **L0 Persistence:** Cross-platform `sand-client-persistence/` readability across all 22 non-secret `.kblob`/`.blob` slices (counts bots, routines, weekly usage cache freshness).
3. **Runtime Telemetry:** `desktop-status.json` PID liveness, `~/.grokbot/local-exec-daemon.json` heartbeat (`servingAt`), and `sand-update-apply-marker.json` staged Squirrel updates (e.g., `1.15.1 → 1.17.0`).
4. **Webhook Format Audit:** Validates `~/.grokbot-link/webhooks.json` and explicitly flags mistaken `whsec_` keys configured on `api2.cursor.sh/automations/webhook/*` Routine URLs (preventing `401 Unauthorized`).
5. **Security Audit:** Scans for an exposed, unauthenticated `127.0.0.1:9333` CDP debug port left open by another bridge, checks `0600` permissions on `api-tokens.json` and `webhooks.json`, verifies SQLite WAL integrity, and confirms `GROKBOT_DROPBOX_DIR` writability.
6. **Safe `--fix`:** Only creates missing `0700` local directories, tightens `0600` permissions on `grokbot-link` state files, runs SQLite integrity checks, and cleans stale dead-PID `api-endpoint.json` files. Never touches Grok Bot data or secrets.

- **Exit codes:** `0` if healthy (or warnings only), `1` if one or more error checks remain.

```bash
npx -y grokbot-link doctor
npx -y grokbot-link doctor --json
npx -y grokbot-link doctor --fix
```

---

### 4.2 `init`, `token`, `webhook`, `service` — Setup & Administration

#### `init` — One-Command Client Registration & Initial Token Setup

```bash
grokbot-link init --client <antigravity|claude|codex|cursor> [--write] [--json]
```

- Prints exact copy-paste MCP configuration for the target client (or safely merges into the client config file when `--write` is passed without overwriting other MCP servers).
- Mints an initial `scrypt`-hashed `gb_live_*` Bearer token in `api-tokens.json` and writes the client token to `0600` `~/.grokbot-link/cli-token.txt` (never printing raw Bearer tokens to `stdout`).

```bash
grokbot-link init --client antigravity
grokbot-link init --client claude --write
grokbot-link init --client codex --write
grokbot-link init --client cursor --write
```

#### `token` — Scoped Bearer Token Management

```bash
grokbot-link token create --name <label> [--scopes read,message,event:ingest,memory:write] [--confirm-high-risk] [--out <path>] [--json]
grokbot-link token list [--json]
grokbot-link token revoke <keyId> [--json]
```

- Default scopes: `read,message,event:ingest,memory:write`.
- Including `approval` or `team:manage` requires explicit `--confirm-high-risk`.
- Raw secret is written to `0600` `--out` (default `~/.grokbot-link/cli-token.txt`) rather than echoed to terminal logs.

#### `webhook` — L1 Official Routine Webhook Aliases

```bash
grokbot-link webhook add <alias> --url <https://api2.cursor.sh/automations/webhook/...> --key <crsr_...> [--bot <name>] [--auth-mode bearer|standard-webhooks|hmac-hex] [--callback-base-url <https://...>] [--no-dropbox]
grokbot-link webhook list [--json]
grokbot-link webhook remove <alias>
```

- Defaults to `--auth-mode bearer` (`Authorization: Bearer crsr_<key>`) matching official `docs.grok.com` Routine Webhooks.
- Warns or rejects if a `whsec_` key is passed for a `bearer` Routine Webhook URL (see [docs/WEBHOOKS.md](./WEBHOOKS.md)).
- Supports `--bearer-token` as an alias for `--key`.

```bash
grokbot-link webhook add x-scout \
  --url "https://api2.cursor.sh/automations/webhook/auto_01JEXAMPLE" \
  --key "crsr_your_routine_key" \
  --bot "X-Scout"
```

#### `service` — Background Daemon Templates (Zero Focus Stealing)

```bash
grokbot-link service template [--platform macos|linux] [--port 17840] [--openai-compat]
```

Prints a ready-to-install macOS `LaunchAgent` plist (`~/Library/LaunchAgents/com.euanformoney.grokbot-link.plist`, label `com.euanformoney.grokbot-link`) or Linux `systemd` user service (`~/.config/systemd/user/grokbot-link.service`) running `grokbot-link serve` silently in the background. Never calls `open -a`, `activate`, or steals macOS keyboard focus.

---

### 4.3 `serve` — Start the Unified Local Control Plane

```bash
grokbot-link serve [--host 127.0.0.1] [--port 17840] [--openai-compat] [--hub] [--confirm-lan]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host <ip>` | `127.0.0.1` | Bind address (non-loopback requires explicit `--confirm-lan`) |
| `--port <num>` | `17840` | TCP port for REST `/v1/*`, SSE, and `/mcp` |
| `--openai-compat` | `false` | Mount opt-in `/compat/openai/v1/{models,chat/completions}` endpoints |
| `--hub` | `false` | Mount opt-in L2 Reverse Custom MCP Connector Task-Hub on `/hub/mcp` |
| `--confirm-lan` | `false` | Explicit safety confirmation required when binding outside loopback |

On startup, `serve` reconciles any interrupted runs in SQLite WAL, sweeps expired orphan upload files, starts L0 `fs.watch`, writes `0600` `~/.grokbot-link/api-endpoint.json`, and prints the bound loopback URLs (never printing tokens).

---

### 4.4 `mcp` — Zero-Dependency `stdio` MCP Server Bridge

```bash
grokbot-link mcp [--endpoint <url>] [--token-file <path>] [--direct]
```

- **Default thin-proxy mode:** Auto-discovers `~/.grokbot-link/api-endpoint.json` (or auto-starts the local control plane daemon if none is running) and forwards JSON-RPC `2025-03-26` lines over `stdin`/`stdout` to `POST /mcp`. Never imports `node:sqlite` in thin-proxy mode, keeping `stderr` 100% clean of Node 22 `ExperimentalWarning` output.
- **`--direct` mode:** Runs the MCP handler in-process without starting a persistent HTTP listener (useful for isolated sandboxes or tests).
- Used directly by Antigravity (`agy mcp add grokbot-link -- npx -y grokbot-link mcp`), Claude Code, Codex, and Cursor.

---

### 4.5 `baton` (`send`, `wait`) — Zero-Polling Async Orchestration & Multi-Run Racing

`baton` provides 1:1 parity with DS-Bot's zero-polling baton workflow. Top-level shortcuts `grokbot-link send` and `grokbot-link wait` forward directly to `baton send` and `baton wait`.

```bash
# Subcommands
grokbot-link baton send    (--bot <id|name> | --group <id|name>) (--text "..." | --text-file <path>) \
                           [--mentions "A,B"] [--attach <path>]... [--idempotency-key <key>] \
                           [--transport <layer>] [--cwd <repo>] [--wait] [--timeout <sec>] [--json]

grokbot-link baton wait    <runId...> [--mode any|all] [--timeout <sec>] [--cwd <repo>] [--json]
grokbot-link baton status  <runId> [--json]
grokbot-link baton respond <runId> --action-id <id> [--answer "..."] [--choice allow|reject] [--json]
grokbot-link baton cancel  <runId> [--json]
grokbot-link baton health  [--json]
grokbot-link baton roster  [--filter <kw>] [--bots-only] [--groups-only] [--json]
grokbot-link baton history (--bot <id|name> | --group <id|name>) [--limit 20] [--json]
grokbot-link baton memory  <read|add> --kind <bot|group|team> [--id <id|name>] [--q "..."] [--text "..."] [--topic "..."] [--json]
```

#### Key `baton` Mechanics
- **Zero-polling SSE + `Last-Event-ID`:** `wait` opens `/v1/runs/:runId/events` with exponential reconnect (`1s → 10s`), resuming from the last received event ID with zero polling loops.
- **Multi-run racing (`--mode any`):** Uses `Promise.race` with a shared `AbortController`. The instant **any** run settles (or enters `waiting_human`), sibling SSE streams are aborted immediately to release server SSE leases, returning `{ settled, stillPendingRunIds }`.
- **Automatic Git Workspace Ground Truth (`--cwd <repo>`):** On `send --cwd .`, `baton` writes `{ branch, head, dirty[] }` to a `0600` temp baseline file. On `wait --cwd .` completion, it computes exact repository ground truth (`headBefore`, `headAfter`, `newCommits[]`, `newlyChangedEntries[]`, `diffStat`) independent of the Bot's self-reported prose.

```bash
# Fan out two cloud Bots in parallel and wake on the first settled result
R1=$(grokbot-link baton send --bot X-Scout --cwd . --text "Audit $NVDA sentiment on X" --json | jq -r '.runId')
R2=$(grokbot-link baton send --bot Researcher --cwd . --text "Cross-check $NVDA supply chain notes" --json | jq -r '.runId')

# Zero-polling SSE race — wakes immediately when either finishes
grokbot-link baton wait "$R1" "$R2" --mode any --cwd . --timeout 900 --json
```

---

### 4.6 Instant 0ms L0 Read Commands (`bots`, `routines`, `usage`, `inbox`, `trace`)

All five commands read Grok Bot's local `.kblob`/`.blob` persistence directly in `<15ms` without starting a daemon, opening a debug port, restarting Grok Bot, or stealing focus — and continue working during `SAND_AWAY_PARK` 10-minute background sleep.

#### `bots` — Inspect Bot Roster

```bash
grokbot-link bots [--filter <keyword>] [--include-hidden] [--json]
```

Displays each Bot's ID, name, role, unread count, `busy` / `awaitingUserResponse` flags, active transports, and mapped webhook alias.

#### `routines` — Inspect All Routines (Sleep-Proof)

```bash
grokbot-link routines [--bot <id|name>] [--enabled-only] [--trigger cron|webhook|gmail|group] [--json]
```

Reads `automations.last-listed` directly from disk — returns every Routine, schedule, trigger type, enabled state, and last/next run timestamps even when Grok Bot is parked or closed.

#### `usage` — Weekly Plan Quota & Quota Guard Status

```bash
grokbot-link usage [--json]
```

Reads `weekly-usage.cache` in `0ms` and reports:
- `planLabel` / `unifiedPlanName`
- `percentUsed` & `remainingPercent`
- `nextResetAt` & `hoursUntilReset`
- `wouldRefuseSend`, `additionalUsageLimitHasRoom`, `prepaidBalanceCents`
- `budgetStatus` (`ok` `<75%` | `warn` `>=75%` | `blocked` `>=90%` or `wouldRefuseSend: true`)

#### `inbox` — Human-in-the-Loop (HITL) Approval & Widget Inbox

```bash
grokbot-link inbox [--bot <id|name>] [--include-resolved] [--json]
```

Aggregates all pending `widget` multiple-choice cards, `local-tool-permission` cards, `mobile-tool-permission` cards, and `awaitingUserResponse` bots along with `canRespondViaApi` flags and clickable `grokbot://` deep links.

#### `trace` — Bot-to-Bot Handoff Graph

```bash
grokbot-link trace [--bot <id|name>] [--since <ISO-8601>] [--limit 50] [--json]
```

Parses `fromAgent` / `toAgent` edges across local transcripts to reveal multi-bot delegation chains and handoff counts.

---

### 4.7 `search-x` — Dual-Mode X (Twitter) Intelligence

```bash
grokbot-link search-x "<query>" \
  [--mode auto|fast|deep] \
  [--bot <id|name>] \
  [--allow <handle1,handle2>] \
  [--exclude <handle1,handle2>] \
  [--from YYYY-MM-DD] \
  [--to YYYY-MM-DD] \
  [--limit 15] \
  [--include-quotes] \
  [--json]
```

- **`--mode fast` (L3):** Calls xAI's official `https://api.grok.com/v1/responses` (`x_search`) using `XAI_API_KEY` — 2–5s latency, zero Grok Bot weekly quota burn, guarded by `maxXSearchSpendUsdPerDay` (default `$2.00/day`).
- **`--mode deep` (L1):** Dispatches to a cloud Grok Bot via Routine Webhook + Dropbox `.done` for multi-thread deep investigation.
- **`--mode auto` (default):** Selects L3 when `XAI_API_KEY` is configured and falls back cleanly to L1.
- All returned post bodies are sanitized and wrapped in a random-nonce prompt-injection quarantine envelope.

```bash
# Fast 3-second X intelligence with handle & date filters
grokbot-link search-x "Model Context Protocol Streamable HTTP" \
  --mode fast --from 2026-12-01 --limit 10 --json
```

---

### 4.8 `memory`, `events`, `groups` — Local Control-Plane Data Commands

```bash
# 3-scope Markdown memory (`bot`, `group`, `team`)
grokbot-link memory read  --kind team [--q "webhook"] [--json]
grokbot-link memory add   --kind bot --id X-Scout --topic research --text "Always include tweet URLs and UTC timestamps."
grokbot-link memory edit  --kind bot --id X-Scout --entry-id mem_0123456789abcdef --text "Updated rule."
grokbot-link memory delete --kind bot --id X-Scout --entry-id mem_0123456789abcdef

# Untrusted external event ledger
grokbot-link events emit --source github --type release.published --event-id rel-v0.1.0 --title "Released v0.1.0" --dry-run --json

# Native + local virtual groups
grokbot-link groups list [--json]
grokbot-link groups create --name "Research Squad" --members "X-Scout,Researcher" --mode fanout [--json]
```

---

### 4.9 `fleet` — Declarative Fleet-as-Code (`grokbot.yaml`)

Manage your Bot fleet, webhook aliases, Routines, and weekly quota budgets in Git using Terraform-style plans (see [`examples/grokbot.example.yaml`](../examples/grokbot.example.yaml)):

```bash
# Diff desired grokbot.yaml against live L0 roster, automations, and webhooks.json
grokbot-link fleet plan [grokbot.yaml] [--json]

# Export current live fleet to sanitized YAML or JSON (zero secrets exported!)
grokbot-link fleet export [--out grokbot.yaml] [--format yaml|json] [--json]
```

Plan symbols:
- `+ add` — resource declared in `grokbot.yaml` missing locally
- `~ change` — field drift between `grokbot.yaml` and live L0 state
- `- drift` — live local resource not declared in `grokbot.yaml`

---

### 4.10 `top` — Zero-Dependency ANSI Live Telemetry Dashboard

```bash
grokbot-link top [--once] [--interval 2000]
```

Renders a live terminal dashboard with zero external TUI dependencies:
- Shared weekly quota progress bar + reset countdown + Quota Guard threshold markers (`75%` warn / `90%` block)
- Active and recent runs (`runId`, target, status, transport, elapsed time)
- Live L0–L5 transport capability matrix (`ready` / `unconfigured` / `planned`)
- Pending HITL permission inbox counter
- Recent bot-to-bot handoff edges

Pass `--once` to render a single non-interactive snapshot (great for CI logs or screenshots).

---

## 5. End-to-End Automation Recipes

### Recipe 1: Guarded X Research Before Expensive Fan-Out

```bash
# 1. Check weekly quota in 0ms
USED=$(grokbot-link usage --json | jq -r '.percentUsed // 0')
echo "Weekly quota used: ${USED}%"

# 2. Run zero-Bot-quota fast X search via L3
grokbot-link search-x "grokbot OR \"grok bot\" mcp" --mode fast --limit 10 --json > x-hits.json

# 3. Only dispatch deep cloud synthesis if budget is healthy
RUN_ID=$(grokbot-link send --bot Researcher --idempotency-key "daily-digest-$(date +%F)" \
  --text-file x-hits.json --json | jq -r '.runId')
grokbot-link wait "$RUN_ID" --timeout 600 --json
```

### Recipe 2: Unattended Background Control Plane on macOS (`launchd`)

```bash
# 1. Initialize default token & client config
grokbot-link init --client antigravity --write

# 2. Generate and load LaunchAgent (never calls `open -a` or steals focus)
grokbot-link service template --platform macos \
  > ~/Library/LaunchAgents/com.euanformoney.grokbot-link.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.euanformoney.grokbot-link.plist

# 3. Verify loopback control plane + L0 persistence health
grokbot-link doctor
```

---

*Licensed under the [Apache License 2.0](../LICENSE) · Repository: [`euanformoney/grokbot-link`](https://github.com/euanformoney/grokbot-link)*
