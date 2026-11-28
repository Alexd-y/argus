# Third-Party Licenses — Top-10 Security Integration

This file records every third-party project consulted or integrated as part of the
"GitHub Top-10 Security" integration (see `docs/develop/PROMPT-top10-security-integration.md`).
It is the authoritative provenance + license record for the S0 licensing gate.

> **Scope note.** ARGUS is a **multi-tenant SaaS** with the WRB-001 privacy invariant
> (pentest analysis is local-only, no cloud LLM fallback). This makes **network-copyleft
> (AGPL-3.0)** incompatible with vendoring into the backend. The matrix below encodes that
> constraint. "Vendor" = source copied into this repo. "Binary" = installed into the sandbox
> image, not source-vendored. "Clean-room reference" = read for ideas only, **no code copied**.

## License matrix (verified against the actual cloned sources, 2026-11-28)

| Project | Upstream | License (verified) | Integration posture | Source copied into repo? |
|---|---|---|---|---|
| `aquasecurity/trivy` | github.com/aquasecurity/trivy | Apache-2.0 | Sandbox **binary** (pinned) + VA adapter (S1) | No — binary only |
| `usestrix/strix` | github.com/usestrix/strix | Apache-2.0 | Cherry-pick concepts: Caido-proxy, OpenAPI-ingest (S6) | Only if specific files vendored under `third_party/strix/` |
| `openai/codex-security` | github.com/openai/codex-security | Apache-2.0 | SAST line **or** pattern adoption; LLM → local gateway only (S6) | No — binary/pattern only |
| `elementalsouls/Claude-BugHunter` | github.com/elementalsouls/Claude-BugHunter | **MIT (code) + CC BY 4.0 (content)** | Vendor skill knowledge → prompt-registry + RAG (S4) | **Yes** — `third_party/Claude-BugHunter/` |
| `cloudflare/security-audit-skill` | github.com/cloudflare/security-audit-skill | MIT | Vendor `report-schema.json` + Node validators + disprove-verifier model (S3) | **Yes** — `third_party/cloudflare-security-audit-skill/` |
| `sherlock-project/sherlock` | github.com/sherlock-project/sherlock | MIT | OSINT sandbox **binary** + adapter (S6) | No — binary only |
| `shirudo-dev/shirudo` | github.com/shirudo-dev/shirudo | BSD-2-Clause | Optional sandbox-hardening layer (S8) | No — binary/config only |
| `GyulyVGC/sniffnet` | github.com/GyulyVGC/sniffnet | **MIT OR Apache-2.0** (see note) | Optional detonation traffic capture, **separate process** (S8) | No — binary only |
| `BaaRai/ARTEX` | github.com/BaaRai/ARTEX | **AGPL-3.0** | **Clean-room reference only** — retester / governor / anchors (S7) | **NO — forbidden** |
| `KeygraphHQ/shannon` | github.com/KeygraphHQ/shannon | **AGPL-3.0** | **Clean-room reference only** — reconciliation / SARIF / no-exploit-no-report (S5) | **NO — forbidden** |

### Corrections to the integration prompt (verified facts override the prompt)

1. **`sniffnet` is NOT GPL-3.0.** The prompt (`PROMPT-top10-security-integration.md` §1)
   lists it as GPL-3.0. The actual upstream `Cargo.toml` declares `license = "MIT OR Apache-2.0"`
   and ships both `LICENSE-MIT` and `LICENSE-APACHE`. There is **no copyleft obligation**.
   It is still integrated as a separate process for architectural cleanliness, but this is a
   design choice, not a license requirement.
2. **`Claude-BugHunter` is dual-licensed**, not simply "MIT + CC BY 4.0 attribution":
   `*.py`/`*.sh` are MIT; `*.md` docs, wordlists, regex catalogs and rubrics are CC BY 4.0.
   Attribution to **Sachin Sharma / Claude-BugHunter** is mandatory for the content we vendor.
3. **ARTEX and Shannon remain AGPL-3.0** (verified) → clean-room only, consistent with the prompt.

## Binaries installed into the sandbox image (not source-vendored)

These run **only** via `backend/src/recon/sandbox_tool_runner.py` (`build_sandbox_exec_argv`,
argv list, no shell string). Their license text is reproduced upstream; ARGUS redistributes
only the compiled binary inside `Dockerfile.sandbox` with a pinned version.

- **trivy** (Apache-2.0) — pinned in `Dockerfile.sandbox`.
- **sherlock** (MIT) — pinned package in `Dockerfile.sandbox`.
- **sniffnet** (MIT OR Apache-2.0) — optional, detonation zone only.
- **shirudo** (BSD-2-Clause) — optional runtime hardening layer.

## Source vendored into `third_party/`

See `third_party/<name>/LICENSE` and the per-project `ATTRIBUTION.md`:

- `third_party/cloudflare-security-audit-skill/` — MIT (schema + validators, S3).
- `third_party/Claude-BugHunter/` — MIT + CC BY 4.0 (skill knowledge, S4).

## Forbidden (AGPL — hard rule, enforced by `scripts/ci/license_gate.sh`)

- **No code** from `BaaRai/ARTEX` or `KeygraphHQ/shannon` may be copied, forked, or linked
  into `backend/`. Only independently re-implemented concepts, each tagged in-code with
  `# clean-room reimpl, concept from <repo> (AGPL), no code copied`.

---
*Generated for the ARGUS Top-10 security integration, stage S0. Verified against cloned
upstream sources under `_external/` (git-ignored, not redistributed).*
