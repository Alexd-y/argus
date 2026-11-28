"""Supply-chain scanning layer (S1 — Top-10 security integration).

Extends the existing Trivy integration with the full scanner set
(``vuln,secret,misconfig,license``), a CycloneDX SBOM artifact, and
per-class evidence-tier normalization. Gated by
``settings.scanner_trivy_enabled`` (fail-soft).
"""

from src.recon.supply_chain.trivy_supply_chain import (
    DEFAULT_SCANNERS,
    build_trivy_fs_argv,
    build_trivy_sbom_argv,
    category_for_trivy_class,
    classify_trivy_class,
    normalize_trivy_report,
    store_sbom_artifact,
)

__all__ = [
    "DEFAULT_SCANNERS",
    "build_trivy_fs_argv",
    "build_trivy_sbom_argv",
    "category_for_trivy_class",
    "classify_trivy_class",
    "normalize_trivy_report",
    "store_sbom_artifact",
]
