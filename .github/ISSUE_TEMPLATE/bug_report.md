---
name: Bug Report
about: Report a bug, transport failure, MCP schema issue, focus steal, or regression in grokbot-link
title: "[Bug]: "
labels: ["bug", "triage"]
assignees: ""
---

> **Security & Privacy Reminder:** Never paste `crsr_...` webhook keys, `gb_live_...` Bearer tokens, `XAI_API_KEY`, `whsec_...` signing secrets, or any private Grok Bot chat content. Output from `grokbot-link doctor --json` is read-only and redacted by design.

## Summary

A clear and concise description of the bug.

## Affected Component / Transport

Check all that apply:

- [ ] `L0` Local `.kblob` / `.blob` persistence & `fs.watch`
- [ ] `L1` Official Routine Webhooks (`Authorization: Bearer crsr_...`) / Dropbox / Callback
- [ ] `L2` Reverse Custom Connector Task-Hub (`/hub/mcp`, OAuth 2.1, fenced leases)
- [ ] `L3` Direct xAI `x_search` API
- [ ] `L4` Opt-In Resilient Pipe-CDP (`--remote-debugging-pipe` Unix socket)
- [ ] `L5` Emergency Pure-Background Accessibility fallback (macOS)
- [ ] Unified Control Plane (REST `/v1/*`, SSE `Last-Event-ID`, SQLite WAL, Auth, Memory, Event Ledger, Quota Guard)
- [ ] MCP Server (`stdio`, Streamable HTTP `/mcp`, or OpenAI `/compat/openai/v1/*`)
- [ ] CLI (`baton`, `doctor`, `init`, `fleet`, `top`, or subcommands)
- [ ] **Focus stealing or secret-boundary violation (P0)**

## Environment

| Field | Value |
| :--- | :--- |
| **`grokbot-link` version** | *(run `grokbot-link version`)* |
| **Node.js version** | *(run `node -v`; requires `>=22.13.0`)* |
| **OS & architecture** | *(e.g. macOS 15.x arm64 / Ubuntu 24.04 x64 / Windows 11 x64)* |
| **Grok Bot desktop version** | *(e.g. `1.15.1`, `1.17.0`, or N/A)* |
| **AI client** | *(Google Antigravity / Claude Code / OpenAI Codex / Cursor / OpenAI SDK / Direct CLI)* |

## Steps to Reproduce

1. Run:
   ```bash
   # exact command or sanitized MCP tool call
   ```
2. Observe...

## Expected Behavior

What you expected to happen (including expected `baton` exit code `0 / 2 / 3 / 124 / 1`, if applicable).

## Actual Behavior

What actually happened, including exact error codes (`error.code`) or stack traces.

## Sanitized Diagnostics

Run `npx grokbot-link doctor --json` and paste the sanitized output below:

```json
// paste output of `grokbot-link doctor --json` here
```

## Checklist

- [ ] I searched [existing issues](https://github.com/euanformoney/grokbot-link/issues) to confirm this is not a duplicate.
- [ ] I removed all secrets, tokens (`gb_live_...`, `crsr_...`, `XAI_API_KEY`), and private conversation excerpts.
- [ ] I confirmed my Node.js runtime is `>=22.13.0`.
