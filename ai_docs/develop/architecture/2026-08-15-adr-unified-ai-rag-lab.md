# ADR: Unified AI RAG Lab — scan-corpus retrieval + lab execution boundary

- **Status:** Accepted (retrospective record of decisions already embodied in the codebase)
- **Date:** 2026-08-15
- **Deciders:** ARGUS maintainers
- **Related:** `backend/src/llm/facade.py` (WRB-001 routing), `backend/src/orchestration/lab_autoprovision.py`,
  `backend/src/orchestration/boundary_verifier.py`, `infra/pins/nuclei.yaml`, `infra/Dockerfile.sandbox`

## Context

ARGUS runs an 8-phase pentest pipeline whose analysis stages (orchestration, threat
modeling, vuln analysis, exploitation, validation) historically faced three problems:

1. **LLM routing drift** — early iterations mixed cloud and local models per call
   site, producing cost blowups and non-reproducible analysis (cloud credits run
   out mid-scan; latency varies with vendor).
2. **Deep-scan target deadlock** — `scan_profile=deep` required engagement/lab
   metadata up front, so deep scans against a lab target (juice-shop, DVWA) could
   not start without manual engagement bookkeeping.
3. **Non-reproducible VA engine** — nuclei/nuclei-templates tracked moving
   branches (`dev`/`main`), so template-set drift silently changed scan behaviour
   between builds.

## Decision

1. **Unified AI routing (WRB-001).** A single facade
   (`backend/src/llm/facade.py::call_llm_unified`) routes **all pentest analysis
   tasks** to WhiteRabbitNeo running locally via vLLM (`argus-whiterabbitneo`).
   Cloud models (DeepSeek, OpenAI, OpenRouter) are fallback **only** for report
   generation, executive summaries, and cost summaries — analysis tasks have **no**
   cloud fallback. Perplexity is reserved for OSINT tasks (WRB has no internet).
2. **Lab autoprovision boundary.** `execution_mode=lab_unrestricted` deep scans
   autoprovision a vulnerable lab target (juice-shop / DVWA) and verify the lab
   boundary (`boundary_verifier.verify` + `lab_autoprovision._extract_host`)
   instead of blocking on engagement metadata. Quick (`execution_mode=quick`)
   remains a third immutable execution mode alongside production and lab.
3. **Tenant-scoped RAG corpus.** Scan artifacts (findings, evidence rows, phase
   outputs, chain steps) are indexed per tenant under Postgres RLS and used for
   retrieval-augmented analysis and report generation (Valhalla tier binds
   evidence by `evidence_id`, never by model recollection).
4. **Reproducible nuclei pins (master prompt §23).** The VA engine and template
   catalog are pinned to exact commits and baked into `infra/Dockerfile.sandbox`;
   moving branches are never a runtime dependency:
   - nuclei `v3.11.1` @ commit `a8c88feb4a1c8e961b7902534ce3af97e9d524a4`
   - nuclei-templates `v10.4.7` @ commit `83234ce456da3e90dda86dfbc5e605e64a846df3`

   Pins live in `infra/pins/nuclei.yaml`; `tests/unit/infra/test_phase5_pins.py`
   fails the build on drift between the pin file, this ADR, and the sandbox
   Dockerfile.

## Consequences

- **Positive:** deterministic analysis cost/behaviour; deep scans startable
  against lab targets without manual engagement rows; VA template drift is a
  build failure, not a silent behaviour change; evidence-bound reports.
- **Negative:** local vLLM capacity is a hard dependency for analysis stages
  (cloud cannot cover for them by design); pin bumps require an explicit ADR
  update + Dockerfile change; lab autoprovision keeps a running-target attack
  surface on the compose network (mitigated by boundary verification + dedicated
  `argus-vuln-targets` network).
- **Neutral:** RAG corpus grows with scan history; retention/cleanup is an
  operational concern, not a pipeline one.