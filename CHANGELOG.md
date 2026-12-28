# Changelog

## 1.0.0 — 2026-12-28

- Initial release of **Neuramance OpenAPI & MCP Security Guard**.
- Bundled `0`-import `%default total` Idris 2 Wasm64 formal policy kernel (`wasm/mcp_sec_kernel.wasm`, `20,922 B`).
- Zero-dependency local OpenAPI 3.x / Swagger 2.0 JSON & YAML security linter (OWASP API Top 10 checks) and interactive endpoint preview with one-click `cURL` and `.http` snippet copy.
- Local MCP config & agent metadata security scanner (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `server-card.json`, `AGENTS.md`, `SKILL.md`, `.cursorrules`) detecting prompt-injection poisoning, hardcoded secrets, unpinned `npx` supply-chain risks, plaintext remote `http://` servers, and tool-schema token bloat.
- Deterministic SARIF 2.1.0 export and live remote OpenAPI/MCP endpoint probe.
