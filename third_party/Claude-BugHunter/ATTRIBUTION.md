# Attribution — Claude-BugHunter

**Upstream:** https://github.com/elementalsouls/Claude-BugHunter
**Author:** Sachin Sharma (https://www.linkedin.com/in/sachinsharma8080/)

## License (dual)

- **Code** (`*.py`, `*.sh`): MIT License — `Copyright (c) 2026 Sachin Sharma` (see `LICENSE`).
- **Content** (`*.md` skill methodology, wordlists, regex catalogs, severity rubrics, docs):
  **Creative Commons Attribution 4.0 International (CC BY 4.0)** (see `LICENSE-CONTENT`).

## What ARGUS uses (S4)

The vulnerability-class `hunt-*` skill knowledge (XSS / SQLi / SSRF / IDOR / LFI / SSTI / XXE /
CSRF / CORS / open-redirect, plus the "7-Question Gate") is imported into the ARGUS
prompt-registry under a **sha256 integrity manifest** (`backend/src/orchestration/prompt_integrity.py`)
and indexed into RAG. It is gated behind `knowledge_bughunter_enabled` and used only to supply
payload/bypass/chain context to the Cairn directive generator.

**Attribution preserved per CC BY 4.0.** Modifications (chunking, metadata tagging, manifest
wrapping) are noted here; the underlying methodology remains the author's work.

## Boundaries honored

Per the upstream scope, internal-AD / C2 / post-exploitation / evasion content is **excluded**
from import. ARGUS does not extend directives beyond authorized-target web/app classes.
