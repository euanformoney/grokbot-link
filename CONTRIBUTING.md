# Contributing to `grokbot-link`

Thank you for your interest in contributing to **`grokbot-link`** — the open-source (**Apache-2.0**), zero-dependency CLI and Model Context Protocol (MCP) control plane for Grok Bot.

By participating in this project, you agree to abide by our [Code of Conduct](./CODE_OF_CONDUCT.md). All contributions are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE), Section 5 — Submission of Contributions).

---

## 1. Non-Negotiable Architectural & Security Red Lines

Every pull request is automatically checked against these invariants in CI (`test/security-seo-audit.test.ts`). Please review them before writing code:

| Invariant | Rule |
| :--- | :--- |
| **Zero External Runtime Dependencies** | `package.json` MUST keep `"dependencies": {}`. Use Node.js `>=22.13.0` built-ins only (`node:sqlite`, `node:crypto`, `node:http`, `node:fs`, `node:test`, native `fetch`). |
| **Zero Secret / Credential Extraction** | NEVER open, parse, copy, or log `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, `box-secrets-push-state.v1.json`, `local-exec-daemon-credential.json`, `local-exec-daemon-connection.json`, or any `*.token` file. All file readers MUST pass through `assertNotForbiddenSecretPath()`. |
| **Zero Window Focus Stealing** | NEVER call `open -a`, `bring_to_front`, `Application.activate()`, `delivery_mode: "foreground"`, or `pbcopy` clipboard clobbering. NEVER silently kill or restart `Grok Bot.app`. |
| **Zero Default Open CDP TCP Ports** | Default operation opens `0` debug ports. Never open `--remote-debugging-port=9333`. Optional opt-in L4 Pipe-CDP strictly bridges Chromium `--remote-debugging-pipe` (fd 3/4) to a `0600` Unix socket inside a `0700` directory. |
| **Strict Flat MCP Schemas** | All MCP tool `inputSchema` definitions MUST use flat JSON Schema (`type: "object"`, `additionalProperties: false`, zero `$ref`, `$defs`, `oneOf`, `anyOf`, `allOf`, `const`) and emit both human-readable `content` and typed `structuredContent` with MCP `annotations`. |
| **Official Webhook Protocol Accuracy** | Grok Bot Routine inbound webhooks (`authMode: "bearer"`) MUST send `Authorization: Bearer crsr_<key>` to `https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>` with **no HMAC signature**. Keep `standard-webhooks` (`whsec_`) and `hmac-hex` (`sha256=`) strictly separated. |
| **Apache-2.0 License Consistency** | Keep license metadata as `Apache-2.0` across `LICENSE`, `NOTICE`, `package.json`, `server.json`, docs, and plugins. |

---

## 2. Local Development Setup

### Prerequisites
- **Node.js `>=22.13.0`** (Node 22.13+ or Node 24+ recommended)
- **Git**

### Clone, Build, and Test

```bash
git clone https://github.com/euanformoney/grokbot-link.git
cd grokbot-link

# Installs devDependencies only (typescript, @types/node)
npm ci

# Strict TypeScript check + ESM compilation to dist/
npm run typecheck
npm run build

# Run the full zero-dependency node:test suite (isolated synthetic temp fixtures)
npm test

# Optional read-only local smoke check (never steals focus or writes secrets)
node bin/cli.js doctor --json
```

> **Note on `node:sqlite` in Node 22:** Keep `node:sqlite` isolated inside the control-plane daemon (`src/core/db.ts`), never imported by the ultra-thin `stdio` proxy (`src/control-plane/mcp-stdio.ts`), so `stderr` stays completely free of `ExperimentalWarning` noise for MCP clients.

---

## 3. Repository Layout

| Path | Ownership & Responsibility |
| :--- | :--- |
| `src/core/` | Core kernel: cross-platform paths & secret blacklist (`config.ts`), `node:sqlite` WAL run ledger (`db.ts`), `scrypt` scoped Bearer auth & DNS-rebinding guard (`auth.ts`), `QuotaGuard` (`quota-guard.ts`), nonce prompt-injection quarantine (`quarantine.ts`), JSON Schema validator (`schema-validate.ts`), Schema Self-Healing (`self-healing.ts`), redacted audit logger (`audit.ts`), error catalog (`errors.ts`). |
| `src/control-plane/` | Unified `GrokbotLinkService` (`service.ts`), `127.0.0.1` HTTP server (`server.ts`), REST `/v1/*` (`routes-rest.ts`), SSE + `Last-Event-ID` hub (`sse.ts`), MCP `2025-03-26` Streamable HTTP & flat tool registry (`mcp-http.ts`, `mcp-tools.ts`), thin `stdio` bridge (`mcp-stdio.ts`), opt-in OpenAI-compat layer (`openai-compat.ts`), 3-scope Markdown memory (`memory.ts`), untrusted JSONL event ledger (`event-ledger.ts`), SSRF-safe uploads & `fileRef` (`files.ts`), virtual groups (`virtual-groups.ts`). |
| `src/transports/` | Shared domain contracts (`types.ts`), multi-transport router (`router.ts`), L0 `.kblob`/`.blob` + `fs.watch` (`l0-persistence.ts`), L1 official `Bearer crsr_` Routine Webhooks + Dropbox (`l1-webhook.ts`, `webhook-auth.ts`), L2 reverse connector hub (`l2-connector-hub.ts`), L3 direct xAI `x_search` (`l3-xai-search.ts`), opt-in L4 Pipe-CDP (`l4-pipe-cdp.ts`), emergency L5 pure-background AX (`l5-ax-background.ts`). |
| `src/cli/` & `bin/` | Executable `bin/cli.js`, zero-polling `baton` racing & Git diff proof (`baton.ts`), dry-run `doctor` (`doctor.ts`), client `init` (`init.ts`), declarative `fleet` (`fleet.ts`), live ANSI `top` (`top.ts`), direct subcommands (`commands.ts`). |
| `plugins/` | Native client packages for Google Antigravity, Claude Code, OpenAI Codex, and Cursor. |
| `docs/` & `examples/` | Technical references (`ARCHITECTURE.md`, `WEBHOOKS.md`, `SECURITY.md`, `API.md`, `CLI.md`, `MIGRATION.md`) and sanitized configuration/prompt/recording templates. |
| `test/` | Zero-dependency `node:test` + `node:assert/strict` unit, E2E, and security/SEO gate tests using synthetic `mkdtempSync` fixtures. |

---

## 4. Coding & Testing Guidelines

1. **Strict TypeScript ESM (`NodeNext`):** Inside `src/` — and when importing compiled `../dist/*.js` modules from `test/` — always use explicit `.js` extensions. Sibling TypeScript helpers imported within `test/` (for example `./fixtures/sanitized-persistence.ts`) use `.ts` extensions because `npm test` runs `node --experimental-strip-types --test "test/**/*.test.ts"`. Run `npm run typecheck` with zero warnings or errors.
2. **Hermetic Synthetic Tests:** Tests MUST NEVER read real `~/.grokbot` files, real `sand-secrets.json`, or send traffic to live external APIs. Use `fs.mkdtempSync()` directories, synthetic `.kblob`/`.blob` fixtures, and local `127.0.0.1:0` mock HTTP servers.
3. **Deterministic CLI Exit Codes:** Preserve `baton` exit code semantics across all changes:
   - `0` — `completed`
   - `2` — `waiting_human`
   - `3` — `failed` / `stopped` / `quota/blocked`
   - `124` — `timed_out` (safe to re-run `baton wait`)
   - `1` — usage, auth, or transport error
4. **Update Docs & Examples Together:** When adding or modifying a CLI flag, MCP tool, error code, or config field, update the corresponding reference under `docs/`, `examples/`, and `llms.txt` in the same pull request.

---

## 5. Commit & Pull Request Workflow

1. Fork [euanformoney/grokbot-link](https://github.com/euanformoney/grokbot-link) and create a focused branch (`feat/...`, `fix/...`, `docs/...`, `security/...`).
2. Follow [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat(transports): add cursor pagination to L0 transcript reader`
   - `fix(l1-webhook): transition SQLite run to failed on DNS timeout`
   - `docs(webhooks): clarify Bearer crsr_ vs whsec_ authMode profiles`
   - `security(auth): reject non-loopback Host headers with 403`
3. Run the full verification command before opening your PR:
   ```bash
   npm run typecheck && npm run build && npm test
   ```
4. Fill out the pull request template completely, noting any protocol, schema, or security boundary impacts.

---

## 6. Reporting Security Vulnerabilities

Do **not** open a public GitHub issue for security vulnerabilities. Report them privately via [GitHub Security Advisories](https://github.com/euanformoney/grokbot-link/security/advisories). See [`docs/SECURITY.md`](./docs/SECURITY.md) for our complete security model and non-goals.
