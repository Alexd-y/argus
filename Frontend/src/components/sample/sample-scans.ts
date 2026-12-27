import type { ScanData } from "@/lib/scan-types";
import type { Finding, ScanResults } from "@/lib/scan-results";
import { censusFromFindings } from "@/lib/scan-results";
import { resultsFromCanonical, type DemoFindingsPayload } from "@/lib/live-findings";
import sampleReport from "../../../JSON_samples/sample_report.json";

const SAMPLE_TARGET = "heimdall.demo";

function patchFinding(finding: Finding, patch: Partial<Finding>): Finding {
  return { ...finding, ...patch };
}

function buildRetestedResults(before: ScanResults): ScanResults {
  const findings = before.findings.map((finding) => {
    // Resolve a few critical demos on retest so the sample diff shows progress.
    if (finding.name.includes("Remote Desktop Service Exposed")) {
      return patchFinding(finding, {
        status: "pass",
        headline: "Remote Desktop is no longer reachable from the Internet.",
      });
    }
    if (finding.name.includes("Environment Configuration File Publicly Accessible")) {
      return patchFinding(finding, {
        status: "pass",
        headline: "Environment configuration file is no longer publicly accessible.",
      });
    }
    if (finding.name.includes("TLS Certificate Has Expired")) {
      return patchFinding(finding, {
        status: "fail",
        headline: "TLS certificate expires within 14 days.",
      });
    }
    return finding;
  });

  const headerFails = findings.filter(
    (item) => /header|web security/i.test(item.group) && item.status === "fail"
  ).length;
  const sslFails = findings.filter(
    (item) => item.group.toLowerCase().includes("cryptograph") && item.status === "fail"
  ).length;

  return {
    ...before,
    ...censusFromFindings(findings),
    findings,
    headerIssues: headerFails,
    sslIssues: sslFails,
  };
}

const baseResults = resultsFromCanonical(sampleReport as DemoFindingsPayload, "premium", SAMPLE_TARGET);
const retestedResults = buildRetestedResults(baseResults);

export const SAMPLE_SCAN_BEFORE: ScanData = {
  id: "sample",
  target: SAMPLE_TARGET,
  email: "owner@heimdall.demo",
  tier: "premium",
  status: "complete",
  stage: "Generating report",
  stageIndex: 4,
  progress: 100,
  error: null,
  results: baseResults,
  parentScanId: null,
  darkWebMonitoring: true,
  paid: true,
  quota: {
    included: 6,
    extra: 0,
    extraCap: 3,
    used: 1,
    remaining: 5,
    capacity: 6,
    periodEnd: "2026-09-01T12:00:00.000Z",
    canRetest: true,
    canBuyExtra: false,
    subscriptionStatus: "active",
    canManageBilling: false,
  },
  createdAt: "2026-08-01T12:00:00.000Z",
  completedAt: "2026-08-01T12:00:00.000Z",
};

export const SAMPLE_SCAN_AFTER: ScanData = {
  ...SAMPLE_SCAN_BEFORE,
  parentScanId: "sample",
  results: retestedResults,
  quota: {
    ...SAMPLE_SCAN_BEFORE.quota!,
    used: 2,
    remaining: 4,
    canRetest: true,
  },
  createdAt: "2026-08-23T12:00:00.000Z",
  completedAt: "2026-08-23T12:00:00.000Z",
};
