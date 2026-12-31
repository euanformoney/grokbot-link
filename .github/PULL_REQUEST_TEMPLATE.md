## Summary

Describe what this pull request changes and why.

- Closes #

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds capability)
- [ ] Breaking change (fix or feature that changes existing contracts or CLI exit codes)
- [ ] Transport / Control-Plane / Protocol change
- [ ] Security, privacy, or anti-focus-stealing hardening
- [ ] Documentation, plugins, examples, or CI/CD

## Architecture & Safety Checklist

Every pull request to `euanformoney/grokbot-link` must uphold these project invariants:

- [ ] **Zero runtime dependencies**: `package.json` keeps `"dependencies": {}` (and no runtime `optionalDependencies`).
- [ ] **Zero focus stealing**: No `open -a`, `bring_to_front`, `Application.activate()`, `delivery_mode: "foreground"`, or `pbcopy` clipboard clobbering.
- [ ] **Zero secret scraping**: Never reads `sand-secrets.json`, `Cookies`, `Local Storage`, `Session Storage`, or `local-exec-daemon-credential.json`.
- [ ] **Zero default open debug ports**: Does not open or connect to unauthenticated TCP debug ports (such as `127.0.0.1:9333`) by default.
- [ ] **Flat MCP JSON Schemas** *(if modifying MCP tools)*: Zero `$ref`, `$defs`, `oneOf`, `anyOf`, `allOf`, or `const`; includes MCP `annotations` and `structuredContent`.
- [ ] **Apache-2.0 & repository hygiene**: New files comply with **Apache-2.0** licensing and reference `euanformoney/grokbot-link`.

## Verification

List the checks you ran locally and your environment (Node.js version & OS):

- [ ] `npm run typecheck`
- [ ] `npm run build`
- [ ] `npm test`
- [ ] Verified read-only `node bin/cli.js doctor --json` *(if touching L0 persistence, CLI, or config)*
- [ ] Added or updated `node:test` unit/integration tests using isolated temp directories and sanitized fixtures

**Tested on:**
- Node.js: *(e.g. v22.14.0 / v24.x)*
- OS: *(e.g. macOS / Ubuntu / Windows)*

## Breaking Changes & Migration Notes

Describe any breaking changes, migration steps, or `CHANGELOG.md` entries if applicable (or write `None`).
