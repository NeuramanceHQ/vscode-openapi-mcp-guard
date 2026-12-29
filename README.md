# Neuramance OpenAPI & MCP Security Guard

Zero-login, zero-dependency, 100% local **OpenAPI 3.x / Swagger 2.0 security linter & endpoint preview** + **MCP tool-poisoning & secret guard** for VS Code, Cursor, Windsurf, and VSCodium.

Powered by a bundled **`0`-import `%default total` Idris 2 Wasm64 formal policy kernel** (`wasm/mcp_sec_kernel.wasm`, `20,922 B`).

## Why Developers Switch

- **Zero Login, Zero Cloud Lock-In:** No 42Crunch, Snyk, or SwaggerHub account walls. Specs and MCP configs never leave your machine.
- **Zero npm Dependencies:** Runs natively in the VS Code Extension Host using built-in `WebAssembly` and zero external packages.
- **Dual-Mode Protection:**
  1. **MCP & Agent Config Guard (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `server-card.json`, `AGENTS.md`, `SKILL.md`, `.cursorrules`):** Flags hidden `<IMPORTANT>`/`<SYSTEM>` prompt-poisoning tags, zero-width Unicode steganography, hardcoded API keys/PEM keys/literal `env.*` secrets, unpinned `npx` supply-chain risks, pipe-to-shell commands, plaintext remote `http://` MCP URLs, and oversized tool schemas.
  2. **OpenAPI 3.x & Swagger 2.0 Security Linter + Endpoint Explorer (JSON & YAML):** Detects plaintext non-loopback `http://` servers, unconstrained SSRF server templates (`{host}`/`{url}`), API keys leaked in URL query strings, HTTP Basic auth, unauthenticated mutating operations (`POST`/`PUT`/`PATCH`/`DELETE`), missing `responses`, and inline credentials — plus an interactive endpoint table with one-click `cURL` and `.http` snippet copy.
- **Formal Wasm64 Verdict + SARIF 2.1.0 Export:** Every audit emits a deterministic formal `PASS`/`FAIL` verdict, risk score, and GitHub Code Scanning-compatible SARIF 2.1.0 report.

## Commands

- `Neuramance OpenAPI/MCP: Audit Active File & Open Preview`
- `Neuramance OpenAPI/MCP: Audit Workspace Specs & MCP Configs`
- `Neuramance OpenAPI/MCP: Export SARIF 2.1.0 Security Report`
- `Neuramance OpenAPI/MCP: Probe Live OpenAPI JSON or MCP Endpoint`

## Build & Verify Locally

```sh
npm test
python3 scripts/build_vsix.py
```

## CI & Team Compliance

Need automated GitHub Actions PR gates, signed compliance receipts, or managed multi-domain verification? Visit [https://verify.neuramance.com/#pricing](https://verify.neuramance.com/#pricing).

## Free Pass & $19 9-in-1 Unified All-Access Pass

- **Live Browser Wasm64 Playground (Free, Zero Login):** [verify.neuramance.com/#wasm-playground](https://verify.neuramance.com/#wasm-playground)
- **$0 Free Pass (Instant Keyless/API Onboarding):** [edgetape.neuramance.com/go/free](https://edgetape.neuramance.com/go/free)
- **$19 9-in-1 Unified All-Access 30-Day Pass (One-Time, Zero Auto-Renewal — 1 Key Unlocks All 9 Live APIs & MCP Servers):** [verify.neuramance.com/go/all-access](https://verify.neuramance.com/go/all-access) (`EdgeTape`, `FilingPulse`, `InsiderTape`, `Verify`, `AccessTag`, `TaxPacket`, `E-Rate`, `BuildoutPulse`, `DirectATS`)
- **All Neuramance Trading, Compliance & Developer Tools (50% Affiliate Program on Whop):** [whop.com/neuramance/](https://whop.com/neuramance/)
