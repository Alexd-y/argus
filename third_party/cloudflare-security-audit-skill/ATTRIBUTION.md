# Attribution — cloudflare/security-audit-skill

**Upstream:** https://github.com/cloudflare/security-audit-skill
**License:** MIT — `Copyright (c) 2025-2026 Cloudflare, Inc.` (see `LICENSE`).

## What ARGUS uses (S3)

Vendored verbatim (kept in sync here, invoked as pre-flight validation):

- `report-schema.json` — JSON Schema for findings + coverage ledger.
- `validate-findings.cjs` — zero-dependency Node validator for findings.
- `validate-coverage-ledger.cjs` — zero-dependency Node validator for the coverage ledger.

Also adopted (as an architectural model, re-implemented in ARGUS, not copied): the
**"disprove-the-candidate verifier"** — a fresh agent whose job is to refute a candidate
finding before it may be marked CONFIRMED. See
`backend/src/orchestration/coverage/` and the arbiter disprove role.

Vendored copies live under `backend/src/reports/schema/vendor/cloudflare/` for runtime use;
this directory holds the license of record.
