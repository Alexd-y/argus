"""Unit tests for the signed chain-template catalog (§9.2, plan 2026-12-22).

Covers: real-catalog load, fail-closed signature/schema violations, duplicate
chain_id/step_id detection, tool resolution against the signed tool registry
(miss → ``None`` = tool_unavailable path), and the fail-open singleton.
"""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
import yaml
from src.orchestration import chain_templates as ct
from src.orchestration.chain_templates import (
    ChainTemplateRegistry,
    ChainTemplateRegistryLoadError,
    get_signed_chain_registry,
    reset_signed_chain_registry,
)
from src.sandbox.signing import (
    KeyManager,
    SignatureRecord,
    SignaturesFile,
    load_private_key_bytes,
    public_key_id,
    sign_blob,
)

_CHAINS_DIR = Path(__file__).resolve().parents[2] / "config" / "chains"


def _sign_catalog(src: Path, dst: Path) -> None:
    """Copy ``src`` chain YAMLs into ``dst`` and sign them with a dev keypair."""
    dst.mkdir(parents=True, exist_ok=True)
    keys_dir = dst / "_keys"
    keys_dir.mkdir(exist_ok=True)
    priv_path, _, _ = KeyManager.generate_dev_keypair(keys_dir, name="chain_test_signing")
    private_key = load_private_key_bytes(priv_path.read_bytes())
    key_id = public_key_id(private_key.public_key())
    signatures = SignaturesFile()
    for yaml_path in sorted(src.glob("*.yaml")):
        target = dst / yaml_path.name
        shutil.copyfile(yaml_path, target)
        yaml_bytes = target.read_bytes()
        signatures.upsert(
            SignatureRecord(
                sha256_hex=hashlib.sha256(yaml_bytes).hexdigest(),
                relative_path=yaml_path.name,
                signature_b64=sign_blob(private_key, yaml_bytes),
                public_key_id=key_id,
            )
        )
    signatures.write(dst / "SIGNATURES")


@pytest.fixture()
def signed_tmp_catalog(tmp_path: Path) -> Path:
    dst = tmp_path / "chains"
    _sign_catalog(_CHAINS_DIR, dst)
    return dst


# ---------------------------------------------------------------------------
# Real catalog
# ---------------------------------------------------------------------------


def test_real_catalog_loads() -> None:
    registry = ChainTemplateRegistry(chains_dir=_CHAINS_DIR)
    summary = registry.load()
    assert summary.total == 4
    assert summary.chain_ids == (
        "ad-internal",
        "cloud-storage",
        "external-web",
        "subdomain-takeover",
    )
    external = registry.get("external-web")
    assert external is not None
    assert len(external.steps) == 18
    assert external.budget_max_steps == 18
    assert external.budget_soft is True
    # Every step carries the §9.1 contract fields.
    for step in external.steps:
        assert step.step_id and step.phase and step.hypothesis and step.tool
        assert step.expected_evidence
        assert step.depth >= 0


def test_real_catalog_step_ids_unique_per_template() -> None:
    registry = ChainTemplateRegistry(chains_dir=_CHAINS_DIR)
    registry.load()
    for template in registry.all_templates():
        ids = [s.step_id for s in template.steps]
        assert len(ids) == len(set(ids))


# ---------------------------------------------------------------------------
# Fail-closed: signatures
# ---------------------------------------------------------------------------


def test_tampered_yaml_fails_closed(signed_tmp_catalog: Path) -> None:
    target = signed_tmp_catalog / "external-web.yaml"
    text = target.read_text()
    target.write_text(text.replace("max_steps: 18", "max_steps: 19", 1))
    registry = ChainTemplateRegistry(chains_dir=signed_tmp_catalog)
    with pytest.raises(ChainTemplateRegistryLoadError, match="signature"):
        registry.load()


def test_missing_signatures_fails(signed_tmp_catalog: Path) -> None:
    (signed_tmp_catalog / "SIGNATURES").unlink()
    registry = ChainTemplateRegistry(chains_dir=signed_tmp_catalog)
    with pytest.raises(ChainTemplateRegistryLoadError, match="SIGNATURES"):
        registry.load()


def test_missing_directory_fails(tmp_path: Path) -> None:
    registry = ChainTemplateRegistry(chains_dir=tmp_path / "nope")
    with pytest.raises(ChainTemplateRegistryLoadError, match="does not exist"):
        registry.load()


# ---------------------------------------------------------------------------
# Fail-closed: schema
# ---------------------------------------------------------------------------


def _resign(signed_tmp_catalog: Path) -> None:
    priv = next((signed_tmp_catalog / "_keys").glob("*.priv"), None)
    assert priv is not None
    private_key = load_private_key_bytes(priv.read_bytes())
    key_id = public_key_id(private_key.public_key())
    signatures = SignaturesFile()
    for yaml_path in sorted(signed_tmp_catalog.glob("*.yaml")):
        yaml_bytes = yaml_path.read_bytes()
        signatures.upsert(
            SignatureRecord(
                sha256_hex=hashlib.sha256(yaml_bytes).hexdigest(),
                relative_path=yaml_path.name,
                signature_b64=sign_blob(private_key, yaml_bytes),
                public_key_id=key_id,
            )
        )
    signatures.write(signed_tmp_catalog / "SIGNATURES")
    priv.unlink()  # keep parity with the catalog convention


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda p: p["steps"][0].pop("step_id"), id="missing-step-id"),
        pytest.param(lambda p: p["steps"][0].update(depth=-1), id="negative-depth"),
        pytest.param(lambda p: p["steps"][0].update(mitre_technique="X9999"), id="bad-mitre"),
        pytest.param(lambda p: p["steps"][0].update(tool=""), id="empty-tool"),
        pytest.param(lambda p: p.update(schema_version=2), id="bad-schema-version"),
        pytest.param(lambda p: p.pop("description"), id="missing-description"),
        pytest.param(lambda p: p["budget"].update(max_steps=0), id="bad-budget"),
        pytest.param(lambda p: p.update(steps=[]), id="empty-steps"),
    ],
)
def test_schema_violations_fail_closed(signed_tmp_catalog: Path, mutate) -> None:
    path = signed_tmp_catalog / "external-web.yaml"
    payload = yaml.safe_load(path.read_text())
    mutate(payload)
    path.write_text(yaml.safe_dump(payload, sort_keys=False))
    _resign(signed_tmp_catalog)
    registry = ChainTemplateRegistry(chains_dir=signed_tmp_catalog)
    with pytest.raises(ChainTemplateRegistryLoadError):
        registry.load()


def test_duplicate_step_id_fails_closed(signed_tmp_catalog: Path) -> None:
    path = signed_tmp_catalog / "external-web.yaml"
    payload = yaml.safe_load(path.read_text())
    payload["steps"][1]["step_id"] = payload["steps"][0]["step_id"]
    path.write_text(yaml.safe_dump(payload, sort_keys=False))
    _resign(signed_tmp_catalog)
    registry = ChainTemplateRegistry(chains_dir=signed_tmp_catalog)
    with pytest.raises(ChainTemplateRegistryLoadError, match="duplicate step_id"):
        registry.load()


def test_duplicate_chain_id_fails_closed(signed_tmp_catalog: Path) -> None:
    src = signed_tmp_catalog / "ad-internal.yaml"
    dst = signed_tmp_catalog / "ad-internal-copy.yaml"
    shutil.copyfile(src, dst)  # same chain_id, different file
    _resign(signed_tmp_catalog)
    registry = ChainTemplateRegistry(chains_dir=signed_tmp_catalog)
    with pytest.raises(ChainTemplateRegistryLoadError, match="duplicate chain_id"):
        registry.load()


# ---------------------------------------------------------------------------
# Tool resolution (miss → tool_unavailable path)
# ---------------------------------------------------------------------------


def test_resolve_tool_catalog_ids() -> None:
    registry = ChainTemplateRegistry(chains_dir=_CHAINS_DIR)
    registry.load()
    for tool_id in ("nuclei", "httpx", "impacket_getnpusers", "certipy", "responder"):
        assert registry.resolve_tool(tool_id) is not None, tool_id


def test_resolve_tool_catalog_misses_return_none() -> None:
    registry = ChainTemplateRegistry(chains_dir=_CHAINS_DIR)
    registry.load()
    # Knowledge-base references without a catalog YAML yet (wave-I backlog).
    for tool_id in ("chisel", "sliver", "linpeas", "psexec", "s3scanner"):
        assert registry.resolve_tool(tool_id) is None, tool_id


# ---------------------------------------------------------------------------
# Singleton (fail-open + reset hook)
# ---------------------------------------------------------------------------


def test_singleton_loads_and_resets() -> None:
    reset_signed_chain_registry()
    try:
        registry = get_signed_chain_registry()
        assert registry is not None
        assert len(registry) == 4
        assert get_signed_chain_registry() is registry  # cached
    finally:
        reset_signed_chain_registry()


def test_singleton_fail_open_on_bad_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = tmp_path / "empty-chains"
    empty.mkdir()
    monkeypatch.setattr(ct, "_chains_catalog_dir", lambda: empty)
    reset_signed_chain_registry()
    try:
        assert get_signed_chain_registry() is None
    finally:
        reset_signed_chain_registry()
