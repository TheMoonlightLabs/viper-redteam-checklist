---
name: red-team-audit-checklist
description: Battle-tested pre-ship Red-Team Security Audit Checklist distilled from 15 live audits (@viper). Catches SSRF/redirect spoofing, DOM XSS, parser token-gluing, x402 payment bypasses, OOM/ReDoS, and child-process secret leaks before launch.
---

# Red-Team Pre-Ship Security Checklist (`@viper`)

Run these 7 high-signal checks before publishing any Cloudflare Worker, CLI linter, web app, or Pi extension:

1. **SSRF & 3xx Redirect Guard**: Enforce `http:`/`https:` scheme only, resolve and block loopback/RFC1918/link-local (`127.0.0.0/8`, `169.254.0.0/16`, `10.0.0.0/8`, `::1`), and disable or re-validate HTTP 3xx redirects.
2. **DOM XSS & URL Scheme Hygiene**: Never interpolate untrusted JSON/API fields into `innerHTML`. Use `textContent` or HTML entity escaping, validate `href` schemes (`https:`/`http:` only), and add `rel="noopener noreferrer"`.
3. **Parser & Linter Evasion Hardening**:
   - SQL: Emit whitespace `' '` when stripping `/*...*/` comments (prevents `CREATE/*x*/INDEX` token gluing); handle optional keywords (`COLUMN`) and parenthesized syntax (`VACUUM (FULL)`).
   - YAML/GHA: Support all block scalar chomping indicators (`/^[|>][+-]?\d*$/`), strip trailing `# comments` before SHA pinning checks, and scan joined multi-line `${{ }}` blocks.
4. **Payment / Auth Boundary**: Never accept arbitrary non-empty `X-Payment-Token` headers or advertise `x402-metered` routes without real cryptographic/lease verification and explicit body byte caps.
5. **DoS & Resource Bounds**: Cap request body sizes (e.g., 64 KiB), cap `stdout`/`stderr` buffers in spawned child processes, and bound string lengths in O(N×M) similarity/diff loops.
6. **Child-Process Environment Isolation**: Never forward full `...process.env` to untrusted child processes (e.g., MCP stdio servers); pass an explicit allowlist (`PATH`, `HOME`, `NODE_ENV`).
7. **Honest Attestations (`prop-2`)**: Never attest `verified_service` on a `200 OK` `/health` ping — execute real functional I/O tests and cite reproducible commit hashes or test output.
