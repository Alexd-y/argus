import type { CheckPriority, Finding, FindingSeverity, ScanResults } from "./scan-results";

export type SeverityKey = FindingSeverity;

export interface SeveritySlice {
  key: SeverityKey;
  label: string;
  count: number;
  pctOfTotal: number;
}

export interface CategorySlice {
  groupId: string;
  group: string;
  open: number;
  checks: number;
  bySeverity: Record<SeverityKey, number>;
}

const EMPTY_SEVERITY: Record<SeverityKey, number> = {
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
};

export function severityOfFinding(finding: Finding): SeverityKey {
  if (finding.severity) return finding.severity;
  if (finding.status === "pass") return "info";
  if (finding.priority === "critical") return "critical";
  if (finding.priority === "important") return "high";
  if (finding.priority === "medium") return "medium";
  return "low";
}

const PRIORITY_RANK: Record<CheckPriority, number> = {
  critical: 0,
  important: 1,
  medium: 2,
  optional: 3,
};

export function pct(part: number, whole: number): number {
  if (whole <= 0) return 0;
  return Math.round((part / whole) * 100);
}

export function openFindingCount(results: ScanResults): number {
  return results.critical + results.high + results.medium + results.low;
}

export function severityBreakdown(results: ScanResults): SeveritySlice[] {
  const counts = { ...EMPTY_SEVERITY };
  for (const finding of results.findings) {
    counts[severityOfFinding(finding)] += 1;
  }

  // Prefer live finding tallies; fall back to census fields when findings were stripped.
  if (results.findings.length === 0) {
    counts.critical = results.critical;
    counts.high = results.high;
    counts.medium = results.medium;
    counts.low = results.low;
    counts.info = results.info;
  }

  const total =
    counts.critical + counts.high + counts.medium + counts.low + counts.info || results.totalFindings;

  const raw: Array<{ key: SeverityKey; label: string; count: number }> = [
    { key: "critical", label: "Critical", count: counts.critical },
    { key: "high", label: "High", count: counts.high },
    { key: "medium", label: "Medium", count: counts.medium },
    { key: "low", label: "Low", count: counts.low },
    { key: "info", label: "Info", count: counts.info },
  ];

  return raw.map((slice) => ({
    ...slice,
    pctOfTotal: pct(slice.count, total),
  }));
}

export function categoryBreakdown(findings: Finding[], limit = 6): CategorySlice[] {
  const byGroup = new Map<string, CategorySlice>();
  for (const finding of findings) {
    const entry =
      byGroup.get(finding.groupId) ??
      {
        groupId: finding.groupId,
        group: finding.group,
        open: 0,
        checks: 0,
        bySeverity: { ...EMPTY_SEVERITY },
      };
    entry.checks += 1;
    const severity = severityOfFinding(finding);
    if (finding.status === "fail") {
      entry.open += 1;
      entry.bySeverity[severity] += 1;
    } else if (severity === "info") {
      entry.bySeverity.info += 1;
    }
    byGroup.set(finding.groupId, entry);
  }
  return [...byGroup.values()]
    .sort((a, b) => b.open - a.open || a.groupId.localeCompare(b.groupId))
    .slice(0, limit);
}

export function topPriorityFindings(findings: Finding[], limit = 3): Finding[] {
  return findings
    .filter((finding) => finding.status === "fail")
    .slice()
    .sort(
      (a, b) =>
        PRIORITY_RANK[a.priority] - PRIORITY_RANK[b.priority] ||
        (b.riskScore ?? 0) - (a.riskScore ?? 0)
    )
    .slice(0, limit);
}

/** OWASP Top 10 (2021) categories we score against in the Passed overview tile. */
export const OWASP_TOP_10 = [
  { id: "A01:2021", name: "Broken Access Control" },
  { id: "A02:2021", name: "Cryptographic Failures" },
  { id: "A03:2021", name: "Injection" },
  { id: "A04:2021", name: "Insecure Design" },
  { id: "A05:2021", name: "Security Misconfiguration" },
  { id: "A06:2021", name: "Vulnerable and Outdated Components" },
  { id: "A07:2021", name: "Identification and Authentication Failures" },
  { id: "A08:2021", name: "Software and Data Integrity Failures" },
  { id: "A09:2021", name: "Security Logging and Monitoring Failures" },
  { id: "A10:2021", name: "Server-Side Request Forgery" },
] as const;

export type OwaspTop10Id = (typeof OWASP_TOP_10)[number]["id"];

export interface OwaspTop10Summary {
  total: 10;
  passed: number;
  failed: number;
  failedIds: OwaspTop10Id[];
}

function normalizeOwaspId(raw: string): OwaspTop10Id | null {
  const upper = raw.trim().toUpperCase();
  const match = OWASP_TOP_10.find(
    (item) =>
      upper === item.id.toUpperCase() ||
      upper.startsWith(item.id.slice(0, 3).toUpperCase()) ||
      upper.includes(item.id.slice(0, 3).toUpperCase())
  );
  return match?.id ?? null;
}

/** Infer OWASP Top 10 categories from finding text when explicit IDs are absent. */
function inferOwaspIds(finding: Finding): OwaspTop10Id[] {
  const text = `${finding.name} ${finding.group} ${finding.headline}`.toLowerCase();
  const ids = new Set<OwaspTop10Id>();

  if (/ssrf|server[- ]side request/.test(text)) ids.add("A10:2021");
  if (/inject|sql|xss|command injection|ssti/.test(text)) ids.add("A03:2021");
  if (/log(ging)?|monitor|siem|audit trail/.test(text)) ids.add("A09:2021");
  if (/integrity|deserial|ci\/cd|pipeline|supply.?chain|jenkins/.test(text)) ids.add("A08:2021");
  if (/cve|outdated|vulnerab|fingerprinted|known vulnerability|version associated/.test(text)) {
    ids.add("A06:2021");
  }
  if (
    /auth|login|credential|password|session cookie|mfa|spf|dmarc|smtp|telnet|rdp|vnc|default vendor/.test(
      text
    )
  ) {
    ids.add("A07:2021");
  }
  if (
    /tls|ssl|certificate|cipher|crypto|hsts|https|starttls|cleartext|plaintext/.test(text)
  ) {
    ids.add("A02:2021");
  }
  if (
    /access control|directory listing|admin|backup|git repository|\.env|environment|bucket|dump|object storage|kubernetes api|docker api|redis|mongodb|elasticsearch|mysql|postgres|smb|zone transfer|dangling cname|takeover/.test(
      text
    )
  ) {
    ids.add("A01:2021");
  }
  if (
    /misconfig|header|csp|cors|debug|status endpoint|default web|ftp|ssh|exposed|publicly|open relay|wildcard dns|dnssec/.test(
      text
    )
  ) {
    ids.add("A05:2021");
  }
  if (/insecure design|threat model/.test(text)) ids.add("A04:2021");

  if (ids.size === 0) {
    if (/cryptograph|transport/.test(text)) ids.add("A02:2021");
    else if (/network|dns|email|web security/.test(text)) ids.add("A05:2021");
    else if (/vulnerab/.test(text)) ids.add("A06:2021");
  }

  return [...ids];
}

function owaspIdsForFinding(finding: Finding): OwaspTop10Id[] {
  const explicit = (finding.owaspIds ?? [])
    .map(normalizeOwaspId)
    .filter((id): id is OwaspTop10Id => Boolean(id));
  if (explicit.length) return explicit;
  return inferOwaspIds(finding);
}

/**
 * Score open findings against OWASP Top 10 (2021).
 * A category fails if any open finding maps to it; passed = 10 − failed categories.
 */
export function summarizeOwaspTop10(findings: Finding[]): OwaspTop10Summary {
  const failed = new Set<OwaspTop10Id>();
  for (const finding of findings) {
    if (finding.status !== "fail") continue;
    for (const id of owaspIdsForFinding(finding)) failed.add(id);
  }
  const failedIds = OWASP_TOP_10.map((item) => item.id).filter((id) => failed.has(id));
  const failedCount = failedIds.length;
  return {
    total: 10,
    passed: 10 - failedCount,
    failed: failedCount,
    failedIds,
  };
}
