# Vendored: cloudflare/security-audit-skill (MIT)

Source: https://github.com/cloudflare/security-audit-skill
License: MIT — Copyright (c) 2025-2026 Cloudflare, Inc. (see `LICENSE`).

Files vendored verbatim for S3 pre-flight validation:
- `report-schema.json`
- `validate-findings.cjs` (zero-dependency Node validator)
- `validate-coverage-ledger.cjs` (zero-dependency Node validator)

Invoked by `src/reports/schema/preflight.py` (fail-soft: skipped when Node is
absent or the validator cannot run on the host platform). The "disprove-the-
candidate verifier" model is re-implemented (not copied) in
`src/orchestration/coverage/disprove_verifier.py`. See also
`third_party/cloudflare-security-audit-skill/` and `THIRD_PARTY_LICENSES.md`.
