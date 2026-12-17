import type { CheckStatus, ScanResults } from "@/lib/scan-results";
import { openFindingCount } from "@/lib/scan-summary";

export type FindingChange = "fixed" | "regression" | "worsened" | "unchanged";

export type ActiveFindingChange = Exclude<FindingChange, "unchanged">;

export interface FindingChangeEntry {
  findingId: string;
  name: string;
  group: string;
  groupId: string;
  change: ActiveFindingChange;
  before: CheckStatus;
  after: CheckStatus;
}

export interface ScanDiff {
  fixed: number;
  regression: number;
  worsened: number;
  unchanged: number;
  openBefore: number;
  openAfter: number;
  severityDelta: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    passed: number;
  };
  /** Findings whose status changed since the previous scan. */
  changes: FindingChangeEntry[];
}

/** Attached to a report when a previous scan of the same target is available to compare against. */
export interface ScanComparison {
  diff: ScanDiff;
  previousCompletedAt: string | null;
}

function classifyChange(before: CheckStatus, after: CheckStatus): FindingChange {
  if (before === after) return "unchanged";
  if (after === "pass") return "fixed";
  if (before === "pass") return "regression";
  if (before === "warning" && after === "fail") return "worsened";
  return "unchanged";
}

export function compareScanResults(before: ScanResults, after: ScanResults): ScanDiff {
  const beforeMap = new Map(before.findings.map((finding) => [finding.id, finding]));
  const entries: Array<{
    findingId: string;
    name: string;
    group: string;
    groupId: string;
    change: FindingChange;
    before: CheckStatus;
    after: CheckStatus;
  }> = [];

  for (const afterFinding of after.findings) {
    const beforeFinding = beforeMap.get(afterFinding.id);
    if (!beforeFinding) continue;

    entries.push({
      findingId: afterFinding.id,
      name: afterFinding.name,
      group: afterFinding.group,
      groupId: afterFinding.groupId,
      change: classifyChange(beforeFinding.status, afterFinding.status),
      before: beforeFinding.status,
      after: afterFinding.status,
    });
  }

  const fixed = entries.filter((entry) => entry.change === "fixed").length;
  const regression = entries.filter((entry) => entry.change === "regression").length;
  const worsened = entries.filter((entry) => entry.change === "worsened").length;
  const unchanged = entries.filter((entry) => entry.change === "unchanged").length;

  return {
    fixed,
    regression,
    worsened,
    unchanged,
    openBefore: openFindingCount(before),
    openAfter: openFindingCount(after),
    severityDelta: {
      critical: after.critical - before.critical,
      high: after.high - before.high,
      medium: after.medium - before.medium,
      low: after.low - before.low,
      passed: after.passed - before.passed,
    },
    changes: entries.filter(
      (entry): entry is FindingChangeEntry => entry.change !== "unchanged"
    ),
  };
}
