"""S1 — Trivy supply-chain layer unit tests (offline, no Docker/DB).

Pins the S1 acceptance:
- a known secret -> >=1 CONFIRMED finding (secret_leak),
- a known vuln   -> >=1 SUSPECTED finding (supply_chain),
- SBOM argv emits CycloneDX,
- normalization is fail-soft on garbage,
- argv is always a list (never a shell string).
"""

from __future__ import annotations

from src.pipeline.contracts.finding_dto import EvidenceTier, FindingCategory
from src.recon.supply_chain import (
    DEFAULT_SCANNERS,
    build_trivy_fs_argv,
    build_trivy_sbom_argv,
    category_for_trivy_class,
    classify_trivy_class,
    normalize_trivy_report,
)

# A minimal but realistic Trivy JSON report with one vuln, one secret,
# one failing misconfig and one license.
_TRIVY_REPORT = {
    "SchemaVersion": 2,
    "Results": [
        {
            "Target": "requirements.txt",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-1234",
                    "PkgName": "requests",
                    "InstalledVersion": "2.19.0",
                    "FixedVersion": "2.20.0",
                    "Severity": "HIGH",
                    "Title": "requests SSRF",
                    "CweIDs": ["CWE-918"],
                }
            ],
        },
        {
            "Target": "config/app.env",
            "Secrets": [
                {
                    "RuleID": "aws-access-key-id",
                    "Category": "AWS",
                    "Severity": "CRITICAL",
                    "Title": "AWS Access Key",
                    "StartLine": 3,
                    "EndLine": 3,
                    "Match": "AKIAIOSFODNN7EXAMPLE super secret value",
                }
            ],
        },
        {
            "Target": "Dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DS002",
                    "AVDID": "AVD-DS-0002",
                    "Title": "Image user should not be root",
                    "Severity": "HIGH",
                    "Status": "FAIL",
                    "Description": "Running as root",
                    "Resolution": "Add USER directive",
                },
                {
                    "ID": "DS026",
                    "Title": "passed check",
                    "Severity": "LOW",
                    "Status": "PASS",
                },
            ],
        },
        {
            "Target": "package.json",
            "Licenses": [
                {
                    "Name": "GPL-3.0",
                    "PkgName": "some-lib",
                    "Severity": "UNKNOWN",
                    "Category": "restricted",
                }
            ],
        },
    ],
}


def test_classify_trivy_class_tiers():
    assert classify_trivy_class("secret") is EvidenceTier.CONFIRMED
    assert classify_trivy_class("vuln") is EvidenceTier.SUSPECTED
    assert classify_trivy_class("misconfig") is EvidenceTier.SUSPECTED
    assert classify_trivy_class("license") is EvidenceTier.INFORMATIONAL
    # Fail-soft default.
    assert classify_trivy_class("nonsense") is EvidenceTier.INFORMATIONAL


def test_category_mapping():
    assert category_for_trivy_class("secret") is FindingCategory.SECRET_LEAK
    assert category_for_trivy_class("vuln") is FindingCategory.SUPPLY_CHAIN
    assert category_for_trivy_class("misconfig") is FindingCategory.MISCONFIG
    assert category_for_trivy_class("license") is FindingCategory.INFO


def test_build_trivy_fs_argv_is_list_with_full_scanners():
    argv = build_trivy_fs_argv("/scope", scanners=DEFAULT_SCANNERS)
    assert isinstance(argv, list)
    assert all(isinstance(tok, str) for tok in argv)
    assert argv[:2] == ["trivy", "fs"]
    assert "--scanners" in argv
    scanners_val = argv[argv.index("--scanners") + 1]
    assert scanners_val == "vuln,secret,misconfig,license"
    assert argv[-1] == "/scope"
    # No shell metacharacters smuggled into a single token.
    assert not any(" " in tok and "secret value" in tok for tok in argv)


def test_build_trivy_fs_argv_rejects_unknown_scanner():
    argv = build_trivy_fs_argv("/x", scanners=["vuln", "bogus"])
    assert argv[argv.index("--scanners") + 1] == "vuln"


def test_build_sbom_argv_cyclonedx():
    fs = build_trivy_sbom_argv("/scope")
    assert fs[:2] == ["trivy", "fs"]
    assert "--format" in fs and fs[fs.index("--format") + 1] == "cyclonedx"
    img = build_trivy_sbom_argv("alpine:3.19", is_image=True)
    assert img[:2] == ["trivy", "image"]
    assert img[-1] == "alpine:3.19"


def test_normalize_secret_is_confirmed_and_redacted():
    rows = normalize_trivy_report(_TRIVY_REPORT)
    secrets = [r for r in rows if r["trivy_class"] == "secret"]
    assert len(secrets) >= 1
    s = secrets[0]
    assert s["evidence_tier"] == int(EvidenceTier.CONFIRMED)
    assert s["category"] == FindingCategory.SECRET_LEAK.value
    # The raw secret body must never be stored verbatim.
    assert "AKIAIOSFODNN7EXAMPLE" not in str(s["data"]["match"])
    assert "super secret value" not in str(s["data"])


def test_normalize_cve_is_suspected():
    rows = normalize_trivy_report(_TRIVY_REPORT)
    vulns = [r for r in rows if r["trivy_class"] == "vuln"]
    assert len(vulns) >= 1
    v = vulns[0]
    assert v["evidence_tier"] == int(EvidenceTier.SUSPECTED)
    assert v["category"] == FindingCategory.SUPPLY_CHAIN.value
    assert v["data"]["vulnerability_id"] == "CVE-2021-1234"


def test_normalize_misconfig_only_failures():
    rows = normalize_trivy_report(_TRIVY_REPORT)
    misconfigs = [r for r in rows if r["trivy_class"] == "misconfig"]
    # Only the FAIL one, not the PASS one.
    assert len(misconfigs) == 1
    assert misconfigs[0]["data"]["id"] == "DS002"
    assert misconfigs[0]["evidence_tier"] == int(EvidenceTier.SUSPECTED)


def test_normalize_license_informational():
    rows = normalize_trivy_report(_TRIVY_REPORT)
    lics = [r for r in rows if r["trivy_class"] == "license"]
    assert len(lics) == 1
    assert lics[0]["evidence_tier"] == int(EvidenceTier.INFORMATIONAL)
    assert lics[0]["category"] == FindingCategory.INFO.value


def test_normalize_fail_soft():
    assert normalize_trivy_report({}) == []
    assert normalize_trivy_report({"Results": "garbage"}) == []
    assert normalize_trivy_report(None) == []  # type: ignore[arg-type]
    assert normalize_trivy_report({"Results": [None, 42, {"Target": "x"}]}) == []
