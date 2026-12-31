---
name: Feature Request
about: Propose a new MCP tool, transport capability, CLI command, or AI client integration for grokbot-link
title: "[Feature]: "
labels: ["enhancement", "triage"]
assignees: ""
---

## Problem Statement

Describe the workflow limitation or developer pain point this feature would solve.

## Proposed Solution

Describe the desired behavior as concretely as possible — for example, exact CLI commands, MCP tool names and parameters, REST/SSE endpoints, or configuration options.

```text
# Example CLI command, config snippet, or MCP tool call
```

## Area of Impact

Check all that apply:

- [ ] MCP Tools & Resources (`2025-03-26` Streamable HTTP / `stdio`)
- [ ] CLI UX (`baton`, `doctor`, `init`, `fleet`, `top`, subcommands)
- [ ] Multi-Transport Auto-Router (`L0`–`L5`)
- [ ] Control Plane Core (SQLite WAL runs, SSE, 3-scope memory, event ledger, Quota Guard, Prompt-Injection Quarantine)
- [ ] AI Client Packaging (Google Antigravity, Claude Code, OpenAI Codex, Cursor, OpenAI SDK)
- [ ] Documentation, Examples, or CI/CD

## Design Invariants Check

`grokbot-link` enforces strict engineering invariants. Check how this proposal aligns with them (or note any trade-offs below):

- [ ] Preserves **zero external runtime dependencies** (`"dependencies": {}` using Node.js 22.13+/24+ built-ins)
- [ ] Preserves **zero focus stealing** (no `open -a`, `bring_to_front`, `activate`, foreground GUI automation, or clipboard clobbering)
- [ ] Preserves **zero secret scraping** (never reads `sand-secrets.json`, browser cookies, or undocumented credential stores)
- [ ] Uses **strictly flat MCP JSON Schemas** (no `$ref`, `$defs`, `oneOf`, `anyOf`, `allOf`, or `const`) if introducing or changing MCP tools
- [ ] Compatible with **Apache-2.0** licensing

## Alternatives Considered

Describe any workarounds or alternative designs you considered.

## Additional Context

Add links, diagrams, protocol references, or related issues in `euanformoney/grokbot-link`.
