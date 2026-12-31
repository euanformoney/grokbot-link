# Installing `grokbot-link` (AI Agent Playbook)

You are helping the user install and verify **`grokbot-link`** — the open-source (Apache-2.0), zero-dependency **Grok Bot MCP server**, **Grok Bot CLI**, and local **Grok Bot API** control plane (`23` client MCP tools, `3` reverse hub tools, `4` `grokbot://` resources, `0` runtime npm dependencies, `90` zero-dep automated tests).

- **Canonical Repository:** https://github.com/euanformoney/grokbot-link
- **Machine-Readable Index (`llms.txt`):** https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms.txt
- **Webhook Guide (`Bearer crsr_` anti-401):** https://raw.githubusercontent.com/euanformoney/grokbot-link/main/docs/WEBHOOKS.md
- **Security Model:** https://raw.githubusercontent.com/euanformoney/grokbot-link/main/docs/SECURITY.md

Follow these steps in exact order. Tell the user briefly what you are doing at each step. Never steal window focus, never restart `Grok Bot.app`, and never read `sand-secrets.json` or any credential files.

---

## Step 1: Verify Runtime Prerequisites

1. Check Node.js version (`node -v`). **`grokbot-link` requires Node.js `>=22.13.0`** (uses built-in `node:sqlite`, `node:crypto`, `node:http`, and `0` external runtime dependencies).
   - If Node is older than `22.13.0`, ask the user to upgrade Node.js (e.g., `nvm install 22` or https://nodejs.org) before proceeding.
2. Confirm Grok Bot is installed locally (optional if the user only plans to use L1 cloud webhooks or L3 `XAI_API_KEY` search):
   - **macOS:** `~/Library/Application Support/Grok Bot/sand-client-persistence`
   - **Linux:** `~/.config/Grok Bot/sand-client-persistence`
   - **Windows:** `%APPDATA%\Grok Bot\sand-client-persistence`
   - You do **NOT** need Grok Bot focused, foregrounded, or launched with `--remote-debugging-port`.

---

## Step 2: Run the Zero-Touch Diagnostic (`doctor`)

Run a read-only, zero-focus diagnostic first:

```bash
npx -y grokbot-link doctor --json
```

Verify that:
- `ok` is `true`, the `checks` entry with `id: "l0-persistence"` passes (if Grok Bot is installed locally), and `metrics.botsCount`, `metrics.routinesCount`, and `metrics.usagePercentUsed` reflect the detected fleet and weekly plan usage.
- `metrics.cdpPort9333Open` is `false` (if `true`, warn the user that another tool left an unauthenticated debug port open on `127.0.0.1:9333`).
- `doctor` is strictly dry-run and does not modify user chats, focus windows, or touch secret files.

---

## Step 3: Register `grokbot-link` With the Active AI Client

Choose the section matching the client you are running inside. **Before editing any existing JSON/TOML config file, read it and merge the `grokbot-link` entry — never overwrite the user's other MCP servers.**

### Option A: Automated Client Registration (Recommended)

`grokbot-link` includes a built-in config installer that safely merges entries and mints a `0600` local token at `~/.grokbot-link/cli-token.txt` (storing only `scrypt` hashes in `~/.grokbot-link/api-tokens.json`):

```bash
npx -y grokbot-link init --client antigravity   # or: claude | codex | cursor
```

### Option B: Direct Client Commands / Config Snippets

- **Google Antigravity (`agy`):**
  ```bash
  agy mcp add grokbot-link -- npx -y grokbot-link mcp
  ```
  Or merge into `~/.gemini/antigravity/mcp_config.json`:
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

- **Claude Code:**
  ```bash
  claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp
  ```

- **OpenAI Codex:**
  ```bash
  codex mcp add grokbot-link -- npx -y grokbot-link mcp
  ```
  Then verify in `~/.codex/config.toml` under `[mcp_servers.grokbot-link]` that `tool_timeout_sec = 900` (so long-running `baton` or deep research runs never time out prematurely).

- **Cursor (`~/.cursor/mcp.json`) or VS Code (user `mcp.json` under `"servers"`):**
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

- **Streamable HTTP Transport (Optional Persistent Control Plane):**
  Start the local daemon once (`grokbot-link serve` — binds strictly to `127.0.0.1:17840` with `0600` `~/.grokbot-link/api-endpoint.json` and `scrypt` scoped Bearer tokens in `api-tokens.json`; read your client token from `0600` `~/.grokbot-link/cli-token.txt` or `GROKBOT_LINK_TOKEN`), then point Streamable HTTP MCP clients to:
  ```text
  http://127.0.0.1:17840/mcp
  ```

---

## Step 4: Optional — Configure L1 Official Routine Webhooks (For Sending Tasks)

L0 gives instant `0ms` read access (bots, transcripts, routines, weekly usage, HITL inbox) with zero setup. To **send tasks to cloud Grok Bots** with zero focus stealing and immunity to `SAND_AWAY_PARK`, configure an official Routine Webhook alias:

1. Ask the user to copy the **POST to** URL (`https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>`) and **Key** (`crsr_<key>`) from their Grok Bot Routine → **Webhook** settings.
2. **CRITICAL:** Grok Bot Routine Webhooks use **`Authorization: Bearer crsr_<key>`** (`authMode: "bearer"`). Do **NOT** configure `whsec_` HMAC signing (that is only for Enterprise Inference Hooks and causes `401 Unauthorized`).
3. Save the alias via CLI (never echo the raw secret back to logs):
   ```bash
   grokbot-link webhook add <alias> \
     --url "https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>" \
     --key "crsr_<key>" \
     --bot "<Bot Name>"
   ```
4. For untruncated replies (`>4,000` chars) and immunity to Early-ACK bubbles, give the user the copy-paste Routine Dropbox instructions from https://raw.githubusercontent.com/euanformoney/grokbot-link/main/docs/WEBHOOKS.md (writes atomically to `~/.grokbot-link/dropbox/runs/<runId>/output.json` + `.done`).

---

## Step 5: Optional — Enable Fast X (Twitter) Search (L3 Turbo)

If the user has an xAI API key and wants 2–5 second structured X search without spending Grok Bot weekly plan quota:
- Set `XAI_API_KEY` in the MCP server's `env` block or shell environment.
- Daily spend is automatically capped by `QuotaGuard` (default `$2.00/day`).

---

## Step 6: Optional — Install the Agent Skill

For Google Antigravity, Claude Code, or Codex, install the skill from https://raw.githubusercontent.com/euanformoney/grokbot-link/main/plugins/antigravity/SKILL.md into the user's skills directory (for example `~/.gemini/config/skills/grokbot-link/SKILL.md` or `~/.agents/skills/grokbot-link/SKILL.md`). Ready-made plugin bundles are also included under `plugins/claude-code`, `plugins/codex`, and `plugins/cursor`.

---

## Step 7: Safe Read-Only Verification

1. Ask the user to reload/restart their client if required for the new MCP server to appear.
2. Run a **read-only verification only** using `grokbot_list_bots` and `grokbot_usage` (or `grokbot-link bots --json` and `grokbot-link usage --json`).
3. **Do NOT send test messages or trigger live webhooks** against the user's Bots unless the user explicitly asks you to.
4. Report the detected Bot count, weekly quota remaining, and active transports (`L0`, `L1`, `L3`) cleanly to the user.
