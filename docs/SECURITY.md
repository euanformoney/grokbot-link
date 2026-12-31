# Security Model & Non-Goals

`grokbot-link` is engineered from day one as a **zero-secret-extraction, zero-focus-stealing, zero-open-port local control plane**. Every transport layer and protocol surface enforces explicit, verifiable defense-in-depth invariants.

---

## 1. Hard Security Guarantees

### 1.1 Zero Credential / Secret Extraction (Hardcoded Path Blacklist)
Unlike tools that extract session tokens from Grok Bot's private storage, `grokbot-link` **never reads, decrypts, logs, or transmits any Grok Bot secrets**.

`src/core/config.ts` and `src/transports/l0-persistence.ts` enforce a compile-time hardcoded secret path blacklist (`isForbiddenSecretPath()`) that unconditionally refuses to open:
- `sand-secrets.json`
- `Cookies` and `Cookies-journal`
- `Local Storage` and `Session Storage`
- `box-secrets-push-state.v1.json`
- `local-exec-daemon-credential.json`
- `local-exec-daemon-connection.json`
- Any file matching `*.token`

L0 only reads non-sensitive local UI persistence caches (roster metadata, transcripts, routine metadata, weekly usage counters, and daemon PID liveness).

### 1.2 Zero Open CDP Debug Ports by Default
Exposing `--remote-debugging-port=9333` on `127.0.0.1` allows any local process, compromised dependency, or DNS-rebinding attack to call `Runtime.evaluate` inside Electron and hijack every connected app (Gmail, Slack, X, browser sessions).

- **Default mode opens `0` debug ports** (L0 persistence + L1 official Routine Webhooks + L3 official xAI API require zero Chromium debugging interfaces).
- `grokbot-link doctor` actively warns if it detects a leftover unauthenticated `127.0.0.1:9333` CDP port left open by another tool.
- Future opt-in L4 desktop control (M3) is locked strictly to Chromium **`--remote-debugging-pipe`** (inherited anonymous fd 3/4) bridged to a **`0600` Unix domain socket inside a `0700` user directory** — never an unauthenticated TCP port.

### 1.3 Zero Window Focus Stealing & Zero Silent App Restarts
On macOS, even a 10ms window focus switch immediately deactivates InputMethodKit servers (cutting off voice dictation and typing).
- `grokbot-link` **never** calls `open -a`, `bring_to_front`, `Application.activate()`, `delivery_mode: "foreground"`, or `pbcopy` clipboard clobbering.
- `grokbot-link` **never** kills or restarts a running `Grok Bot.app` instance.

---

## 2. Control Plane Hardening (Local HTTP, SSE & MCP)

### 2.1 Loopback-Only Binding & DNS-Rebinding Defense
- The local control plane binds strictly to `127.0.0.1` (default port `17840`), writing connection metadata atomically to `0600` `~/.grokbot-link/api-endpoint.json`.
- Every HTTP request validates the `Host` header against loopback allowlists (`127.0.0.1`, `localhost`, `[::1]`) and rejects browser `Origin` headers to block cross-site and DNS-rebinding attacks.
- Bearer tokens in URL query parameters (`?token=...`) are strictly rejected to prevent accidental leakage into logs, shell history, or referrers.

### 2.2 Scoped `scrypt` Bearer Authentication
- Tokens use the format `gb_live_<keyId8hex>_<256bit>`.
- `~/.grokbot-link/api-tokens.json` (`0600` permissions) stores only `scrypt` (`N=16384, r=8, p=1`) password hashes — never plaintext tokens — verified via constant-time `crypto.timingSafeEqual`.
- Six fine-grained authorization scopes dynamically filter both REST routes and MCP `tools/list`:
  - `read` — list bots/groups, read history, usage, routines, files, and memory
  - `message` — send messages, trigger webhooks, cancel runs, respond to structured questions
  - `event:ingest` — append external events to the untrusted event ledger
  - `memory:write` — add, edit, or delete 3-scope Markdown memory entries
  - `approval` *(high-privilege)* — respond to approval-gated runs
  - `team:manage` *(high-privilege)* — manage virtual groups and administrative settings
- Private Bots return `404 Not Found` (never `403`) to unauthorized tokens so private Bot existence is never leaked.
- Built-in per-token sliding-window rate limits (`120 req/min`) and max concurrent runs (`4`) prevent runaway agent loops.

### 2.3 Upload, Callback & Webhook SSRF Protections
- **Staged Uploads (`POST /v1/uploads`):** Accepts binary streams (`X-Filename-Utf8`) and inline Base64 only. **Remote `http(s)://` URLs are strictly rejected** to eliminate server-side request forgery (SSRF). Enforces `32 MiB`/file, `20` files / `128 MiB` / `30m` TTL per token, magic-byte MIME sniffing, RFC 6266 safe `Content-Disposition`, and startup orphan sweeping.
- **Outbound Webhooks (`L1`):** Fail-closed HTTPS validation blocks private, loopback, and cloud metadata IP ranges by default.
- **Callbacks:** Single-use `callbackToken` bound strictly to one `runId` with a `256 KiB` body cap.

### 2.4 Prompt-Injection Quarantine Envelopes
Grok Bots browse the live web and X (Twitter), meaning their replies can contain adversarial prompt-injection payloads attempting to hijack Claude Code, Codex, or Google Antigravity.
- `src/core/quarantine.ts` strips Unicode bidirectional control characters (Trojan Source) and invisible zero-width characters.
- Untrusted external replies and X posts are wrapped in a **per-call cryptographic random-nonce boundary**:
  ```text
  <<<UNTRUSTED_GROKBOT_DATA_<random_nonce>>>>
  ...external payload...
  <<<END_UNTRUSTED_GROKBOT_DATA_<random_nonce>>>>
  ```
- Heuristic scanners emit structured `securityFlags[]` and tag payloads with `taint: "untrusted"`.

### 2.5 Memory Hygiene & Redacted Audit Logging
- `grokbot_write_memory` runs a `looksSecret()` scanner to block accidental storage of API keys, private keys, or bearer tokens inside Markdown memory files, and enforces a 14-day delete-readd guard (`>=0.8` token containment) so deleted facts are not silently re-injected.
- `api-audit.jsonl` records metadata-only audit trails (timestamps, key IDs, routes, status codes, sanitized error codes) — never raw tokens or private message bodies.
- `sanitizeErrorMessage()` strips file paths, bearer tokens, and secrets from all surfaced errors.

### 2.6 Human-in-the-Loop (HITL) Security Boundaries
- High-risk desktop approvals — `secret` prompts, `browser_hold` challenges, logins, 2FA, CAPTCHAs, and privacy grants — **permanently return `canRespondViaApi: false`** and a `grokbot://` deep link so the human always approves them directly inside `Grok Bot.app`.
- In `v0.1.0` (M0–M2), native Electron `local-tool-permission` and `widget` cards also return `canRespondViaApi: false` + `grokbot://` deep links; only structured L1/L2 `question` prompts accept API responses via `grokbot_respond_run`.

---

## 3. Explicit Non-Goals

`grokbot-link` will **never**:
1. Extract or reverse-engineer session cookies, `sand-secrets.json`, or undocumented private xAI RPC tokens.
2. Bypass Grok Bot authentication, CAPTCHAs, 2FA, or enterprise governance hooks.
3. Auto-approve `secret` / `browser_hold` / privacy permission prompts on behalf of a human.
4. Silently kill, relaunch, or foreground `Grok Bot.app` or overwrite the user's OS clipboard.
5. Open an unauthenticated TCP debugging port on `127.0.0.1` or `0.0.0.0`.

---

## 4. Reporting a Vulnerability

If you discover a security issue in `grokbot-link`, please open a GitHub Security Advisory at [euanformoney/grokbot-link/security/advisories](https://github.com/euanformoney/grokbot-link/security/advisories) rather than posting exploit details in a public issue.
