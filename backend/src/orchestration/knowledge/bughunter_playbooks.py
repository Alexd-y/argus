"""BugHunter vulnerability-class playbooks — S4 knowledge registry.

Maps an ARGUS finding class to a vendored Claude-BugHunter ``hunt-*`` playbook and
loads it under a **sha256 integrity manifest** (NOT the ed25519 catalog). The
Cairn directive generator pulls the matching playbook as context when a class-X
finding appears; the RAG indexer (pgvector) chunks these by class.

# Attribution: Sachin Sharma / Claude-BugHunter (MIT + CC BY 4.0)
# see third_party/Claude-BugHunter/ATTRIBUTION.md and config/prompts/bughunter/ATTRIBUTION.md
"""

from __future__ import annotations

import hashlib
from pathlib import Path

_PLAYBOOK_DIR = (
    Path(__file__).resolve().parents[3] / "config" / "prompts" / "bughunter"
)
_MANIFEST = _PLAYBOOK_DIR / "MANIFEST.sha256"

#: ARGUS finding category -> vendored playbook stem (hunt-<name>).
CATEGORY_TO_PLAYBOOK: dict[str, str] = {
    "sqli": "hunt-sqli",
    "nosqli": "hunt-sqli",
    "xss": "hunt-xss",
    "ssrf": "hunt-ssrf",
    "idor": "hunt-idor",
    "lfi": "hunt-lfi",
    "ssti": "hunt-ssti",
    "xxe": "hunt-xxe",
    "csrf": "hunt-csrf",
    "cors": "hunt-cors",
    "open_redirect": "hunt-open-redirect",
}


def playbook_for_category(category: str) -> str | None:
    """Return the vendored playbook stem for a finding category, if any."""
    return CATEGORY_TO_PLAYBOOK.get((category or "").strip().lower())


def _manifest_entries() -> dict[str, str]:
    entries: dict[str, str] = {}
    if not _MANIFEST.is_file():
        return entries
    for line in _MANIFEST.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            entries[parts[1].strip()] = parts[0].strip()
    return entries


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_playbook(category: str, *, verify: bool = True) -> str | None:
    """Load the playbook text for ``category`` (sha256-verified when ``verify``).

    Returns ``None`` if there is no mapping or the file is missing. Raises
    ``IntegrityError`` if ``verify`` and the on-disk file does not match the
    manifest (fail-closed, mirroring the prompt-integrity contract).
    """
    stem = playbook_for_category(category)
    if stem is None:
        return None
    path = _PLAYBOOK_DIR / f"{stem}.md"
    if not path.is_file():
        return None
    data = path.read_bytes()
    if verify:
        expected = _manifest_entries().get(f"{stem}.md")
        if expected is not None and expected != _sha256(data):
            raise IntegrityError(f"bughunter playbook integrity mismatch: {stem}.md")
    return data.decode("utf-8", errors="replace")


def compute_manifest() -> dict[str, str]:
    """Compute the sha256 manifest of every vendored ``*.md`` playbook (deterministic)."""
    out: dict[str, str] = {}
    if not _PLAYBOOK_DIR.is_dir():
        return out
    # Only the vendored playbooks (hunt-*.md); ATTRIBUTION.md is metadata.
    for path in sorted(_PLAYBOOK_DIR.glob("hunt-*.md")):
        out[path.name] = _sha256(path.read_bytes())
    return out


def verify_manifest() -> list[str]:
    """Return a list of drift messages (empty == OK) between files and the manifest."""
    expected = _manifest_entries()
    actual = compute_manifest()
    drift: list[str] = []
    for name, digest in actual.items():
        if name not in expected:
            drift.append(f"unlisted: {name}")
        elif expected[name] != digest:
            drift.append(f"mismatch: {name}")
    for name in expected:
        if name not in actual:
            drift.append(f"missing: {name}")
    return drift


class IntegrityError(RuntimeError):
    """Raised when a playbook file does not match its sha256 manifest entry."""
