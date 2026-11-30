"""Regenerate / verify the SHA-256 manifest over the D-OFF golden fixtures.

Usage:
    python backend/scripts/cairn_fixtures_manifest.py generate
    python backend/scripts/cairn_fixtures_manifest.py verify

Mirrors backend/scripts/prompt_templates_manifest.py but ranges over the
offensive-directive golden fixtures (``*.json``) under tests/fixtures/cairn.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running as a plain script (python backend/scripts/cairn_fixtures_manifest.py).
_BACKEND = Path(__file__).resolve().parents[1]
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from src.cairn.directives.fixtures_integrity import (  # noqa: E402
    PromptIntegrityError,
    verify_json_fixtures,
    write_manifest,
)

_DEFAULT_DIR = _BACKEND / "tests" / "fixtures" / "cairn"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["generate", "verify"])
    parser.add_argument("--dir", type=Path, default=_DEFAULT_DIR)
    args = parser.parse_args(argv)

    fixtures_dir: Path = args.dir
    if args.command == "generate":
        path = write_manifest(fixtures_dir)
        print(f"wrote {path}")
        return 0

    try:
        verify_json_fixtures(fixtures_dir)
    except PromptIntegrityError as exc:
        print(f"DRIFT: {exc}", file=sys.stderr)
        return 1
    print("ok: fixtures match manifest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
