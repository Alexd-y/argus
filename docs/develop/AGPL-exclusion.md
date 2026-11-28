# AGPL / Copyleft Exclusion Policy — Top-10 Security Integration (S0 gate)

**Status:** binding for the Top-10 security integration (S1–S9).
**Owner:** Svalbard Security Inc.
**Verified:** 2026-11-28 against cloned upstream sources.

> **Correction of the stage sub-prompt.** `PROMPT-top10-security-integration-STAGES.md`
> S0 proposed a document stating "everything is permitted / no import or copy prohibitions."
> That is **not** written here, because it would be factually and legally wrong. The
> authoritative overview (`PROMPT-top10-security-integration.md` §1, §8) and the verified
> license matrix both require the opposite: AGPL network-copyleft projects are **excluded
> from vendoring**. This document records that accurate, binding policy.

## Why AGPL is excluded

ARGUS is a **multi-tenant SaaS** and upholds **WRB-001** (pentest analysis is local-only,
no cloud LLM fallback; target data never leaves the local gateway). The AGPL-3.0 network-use
clause (§13) would extend copyleft obligations to the entire served backend if AGPL code were
incorporated. For a hosted service this is a product-wide obligation, not a per-file one.
The marginal benefit of the two AGPL projects does not justify that, especially since their
planner/worker/asset-graph core is **already** re-implemented in ARGUS as the Cairn port.

## Excluded projects (clean-room reference only)

| Project | License | What we take | What is forbidden |
|---|---|---|---|
| `BaaRai/ARTEX` | AGPL-3.0 | **Ideas only**: retester reproduction loop, noise governor, argv-prefix interception, asset anchors | Copying/forking/linking any ARTEX source into `backend/` |
| `KeygraphHQ/shannon` | AGPL-3.0 | **Ideas only**: dual-stream finding reconciliation, "no-exploit-no-report", SARIF output | Copying/forking/linking any Shannon source into `backend/` |

### Clean-room rules

1. Only the **public description / behavior** of an excluded project may inform ARGUS code.
2. Every re-implemented concept carries an in-code tag:
   `# clean-room reimpl, concept from <repo> (AGPL), no code copied`
3. No excluded-project file is copied into `backend/` or `third_party/`.
4. The clones under `_external/ARTEX` and `_external/shannon` are **git-ignored** working
   copies for reading only; they are never redistributed.

## Permitted (not copyleft-restricted)

- Apache-2.0: `trivy`, `strix`, `codex-security` — vendor/binary/cherry-pick OK.
- MIT: `cloudflare/security-audit-skill`, `sherlock`, `Claude-BugHunter` (code) — vendor OK with notice.
- CC BY 4.0: `Claude-BugHunter` (content) — vendor OK **with attribution** to Sachin Sharma.
- BSD-2-Clause: `shirudo` — OK.
- MIT OR Apache-2.0: `sniffnet` — OK (prompt's "GPL-3.0" label is outdated; verified dual permissive).

## Enforcement

`scripts/ci/license_gate.sh` is a zero-dependency grep gate run in CI:

- **Fails** if any path under `backend/` or `third_party/` contains a marker string from an
  AGPL source header (`BaaRai/ARTEX`, `KeygraphHQ/shannon`, or the AGPL §13 network clause)
  without the clean-room tag.
- **Fails** if a cloud LLM base URL (OpenAI/Bedrock/OpenRouter/Fireworks) is wired into the
  codex-security integration path (WRB-001).
- **Warns** if a vendored `third_party/<name>/` is missing its `LICENSE`.

See also: `THIRD_PARTY_LICENSES.md`, `NOTICE`.
