# Changelog

## 1.1.0 — 2026-12-30

- Recompiled `wasm/mcp_sec_kernel.wasm` (`20,668 B`, `0` imports) on `idris-llvm 0f9835ed`.
- Bundled offline `0`-import Wasm64 entitlement kernel (`wasm/entitlement_kernel.wasm`, `34,092 B`) supporting unified Neuramance Stripe/Whop keys, offline signed tokens, and one-step Stripe checkout claim.
- Added Pro workflow `Neuramance OpenAPI/MCP: Diff OpenAPI / MCP Specs & Export CI Gate (Pro)` detecting removed endpoints, authentication downgrades, new security regressions, and emitting deterministic Markdown, SARIF 2.1.0, and `.github/workflows/neuramance-openapi-mcp-gate.yml`.
- Added `Activate Pro License Key` and `Unlock Pro ($19 All-Access Pass)` commands plus webview Pro actions. All free core workflows remain 100% free and unchanged.

## 1.0.0 — 2026-12-28

- Initial release of **Neuramance OpenAPI & MCP Security Guard**.
- Bundled `0`-import `%default total` Idris 2 Wasm64 formal policy kernel (`wasm/mcp_sec_kernel.wasm`, `20,922 B`).
- Zero-dependency local OpenAPI 3.x / Swagger 2.0 JSON & YAML security linter (OWASP API Top 10 checks) and interactive endpoint preview with one-click `cURL` and `.http` snippet copy.
- Local MCP config & agent metadata security scanner (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `server-card.json`, `AGENTS.md`, `SKILL.md`, `.cursorrules`) detecting prompt-injection poisoning, hardcoded secrets, unpinned `npx` supply-chain risks, plaintext remote `http://` servers, and tool-schema token bloat.
- Deterministic SARIF 2.1.0 export and live remote OpenAPI/MCP endpoint probe.
