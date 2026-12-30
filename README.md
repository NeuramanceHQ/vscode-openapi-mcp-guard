# Neuramance OpenAPI & MCP Security Guard

Zero-login, zero-dependency, 100% local **OpenAPI 3.x / Swagger 2.0 security linter & endpoint preview** + **MCP tool-poisoning & secret guard** for VS Code, Cursor, Windsurf, and VSCodium.

Powered by bundled **`0`-import `%default total` Idris 2 Wasm64 formal kernels** (`wasm/mcp_sec_kernel.wasm`, `20,668 B` + `wasm/entitlement_kernel.wasm`, `34,092 B`, compiled with `idris-llvm 0f9835ed`).

## Free Forever vs Pro Unlock

| Feature | Free Core (Zero Login) | Pro / All-Access Pass ($19) |
|---|---|---|
| Local OpenAPI 3.x / Swagger 2.0 security linter (JSON & YAML) | Included | Included |
| MCP & agent config poisoning / secret / unpinned-`npx` scanner | Included | Included |
| Interactive endpoint explorer with 1-click `cURL` & `.http` copy | Included | Included |
| Single-file SARIF 2.1.0 export & live remote OpenAPI/MCP probe | Included | Included |
| **Multi-Spec Breaking-Change Diff** (removed endpoints, auth regressions, added MCP poisoning) | — | **Included** |
| **Signed Diff Markdown + SARIF 2.1.0 + GitHub Actions CI Gate Generator** | — | **Included** |
| **1 Key Unlocks All 5 Neuramance Extensions + 9 Live APIs/MCP Servers** | — | **Included** |

All core single-file, workspace audit, SARIF export, and remote probe workflows remain 100% free with zero nagware, zero login walls, and zero telemetry.

## Instant Pro Activation (Zero Account Required)

1. Get an instant key via **[$19 30-Day All-Access Pass (Stripe, One-Time)](https://verify.neuramance.com/go/pass)**, **[$19 All-Access Pass (Whop)](https://verify.neuramance.com/go/all-access)**, **[$49/mo Pro](https://verify.neuramance.com/go/pro)**, or **[$199/mo Team](https://verify.neuramance.com/go/team)**.
2. Run **`Neuramance OpenAPI/MCP: Activate Pro License Key`** from the Command Palette and paste your `nv_live_...`, `nm_...`, `mem_...`, offline `nm1....`, or Stripe `cs_live_...` session ID.
3. Entitlement verification runs 100% locally inside `wasm/entitlement_kernel.wasm` (`0` host imports, `%default total` Idris 2 proof-erased).

## Commands

- `Neuramance OpenAPI/MCP: Audit Active File & Open Preview`
- `Neuramance OpenAPI/MCP: Audit Workspace Specs & MCP Configs`
- `Neuramance OpenAPI/MCP: Diff OpenAPI / MCP Specs & Export CI Gate (Pro)`
- `Neuramance OpenAPI/MCP: Export SARIF 2.1.0 Security Report`
- `Neuramance OpenAPI/MCP: Probe Live OpenAPI JSON or MCP Endpoint`
- `Neuramance OpenAPI/MCP: Activate Pro License Key`
- `Neuramance OpenAPI/MCP: Unlock Pro ($19 All-Access Pass)`

## Build & Verify Locally

```sh
npm test
python3 scripts/build_vsix.py
```

## Pricing & Support

- **$19 30-Day All-Access Pass (Stripe, One-Time):** [verify.neuramance.com/go/pass](https://verify.neuramance.com/go/pass)
- **$19 30-Day All-Access Pass (Whop):** [verify.neuramance.com/go/all-access](https://verify.neuramance.com/go/all-access)
- **$49/mo Pro Plan:** [verify.neuramance.com/go/pro](https://verify.neuramance.com/go/pro)
- **$199/mo Team Plan:** [verify.neuramance.com/go/team](https://verify.neuramance.com/go/team)
