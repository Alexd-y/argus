"""H-8: Aggressive VA defaults are documented consistently in .env.example."""

from __future__ import annotations

from pathlib import Path

ENV_EXAMPLE = Path(__file__).resolve().parents[2] / "infra" / ".env.example"


class TestEnvExampleDefaults:
    """The dev-lab .env.example documents the shipped aggressive-VA posture."""

    def test_env_example_exists(self) -> None:
        assert ENV_EXAMPLE.exists(), f".env.example not found at {ENV_EXAMPLE}"

    def test_sqlmap_va_enabled_matches_env_example(self) -> None:
        # The dev-lab .env.example ships sqlmap VA ENABLED (lab_unrestricted
        # posture); the production safety net is the code default
        # (sqlmap_va_enabled=False in src/core/config.py) plus the tool
        # approval policy — env.example must stay aligned with the shipped
        # infra/.env.example template instead of pinning the old value.
        content = ENV_EXAMPLE.read_text(encoding="utf-8")
        assert "SQLMAP_VA_ENABLED=true" in content, (
            "SQLMAP_VA_ENABLED must be explicitly set to true in .env.example"
        )
