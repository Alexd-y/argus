# third_party/

Source vendored from permissively-licensed upstream projects for the Top-10 security
integration. Each subdirectory keeps the upstream `LICENSE` (and `NOTICE`/`LICENSE-CONTENT`
where the upstream ships them) plus an `ATTRIBUTION.md`.

| Dir | License | Used by |
|---|---|---|
| `cloudflare-security-audit-skill/` | MIT | S3 — coverage-ledger + findings validators + disprove-verifier |
| `Claude-BugHunter/` | MIT (code) + CC BY 4.0 (content) | S4 — vulnerability-class playbooks → prompt-registry + RAG |

**Not here:** AGPL-3.0 projects (`ARTEX`, `shannon`) are never vendored — clean-room reference
only (see `docs/develop/AGPL-exclusion.md`). Sandbox binaries (`trivy`, `sherlock`, `sniffnet`,
`shirudo`) are installed in `Dockerfile.sandbox`, not source-vendored; their licenses are
recorded in `THIRD_PARTY_LICENSES.md`.
