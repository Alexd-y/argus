/**
 * Adapters that translate raw ARGUS backend payloads into the Ragnarøk canonical
 * model the public report UI already renders. Keeping this isolated means the
 * backend bridge reuses every bit of the existing tier-gating, grouping, census
 * and report logic in `live-findings.ts` / `scan-results.ts` unchanged.
 */

import "server-only";
import { normalizeHostname } from "../domain-verification";
import { SCAN_STAGES } from "../scan-tiers";
import type { ScanStatus } from "../scan-types";
import type { CanonicalFinding, DemoFindingsPayload } from "../live-findings";
import type { BackendFinding, BackendReport } from "./client";

/** Map the backend `status` enum onto the public {@link ScanStatus}. */
function mapBackendStatus(raw: unknown): ScanStatus {
  switch (String(raw ?? "").toLowerCase()) {
    case "queued":
    case "pending":
      return "pending";
    case "completed":
    case "complete":
      return "complete";
    case "failed":
    case "error":
    case "cancelled":
    case "canceled":
      return "failed";
    case "running":
    default:
      return "running";
  }
}

function stageIndexFromProgress(progress: number): number {
  if (!Number.isFinite(progress) || progress <= 0) return 0;
  const idx = Math.floor((progress / 100) * SCAN_STAGES.length);
  return Math.min(Math.max(idx, 0), SCAN_STAGES.length - 1);
}

export interface BackendProgress {
  status: ScanStatus;
  stage: string;
  stageIndex: number;
  progress: number;
  error: string | null;
}

/** Derive public-facing progress fields from a backend `ScanDetailResponse`. */
export function backendStatusToProgress(raw: Record<string, unknown>): BackendProgress {
  const status = mapBackendStatus(raw.status);
  const progressRaw = typeof raw.progress === "number" ? raw.progress : 0;
  const progress =
    status === "complete" ? 100 : Math.min(Math.max(Math.round(progressRaw), 0), 99);
  const stageIndex = status === "complete" ? SCAN_STAGES.length - 1 : stageIndexFromProgress(progress);
  const phase =
    (typeof raw.stage === "string" && raw.stage) ||
    (typeof raw.phase === "string" && raw.phase) ||
    SCAN_STAGES[stageIndex] ||
    "";
  const error = typeof raw.error === "string" ? raw.error : null;
  return { status, stage: phase, stageIndex, progress, error };
}

// ---------------------------------------------------------------------------
// Finding → CanonicalFinding mapping
// ---------------------------------------------------------------------------

/** OWASP Top 10:2025 short id → human-readable title. */
const OWASP_TOP10_2025_TITLES: Record<string, string> = {
  A01: "Broken Access Control",
  A02: "Security Misconfiguration",
  A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures",
  A05: "Injection",
  A06: "Insecure Design",
  A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures",
  A09: "Security Logging & Alerting Failures",
  A10: "Mishandling of Exceptional Conditions",
};

function owaspGroupLabel(category: unknown): string {
  const key = String(category ?? "").trim().toUpperCase();
  if (!key) return "Other Findings";
  return OWASP_TOP10_2025_TITLES[key] ?? key;
}

const TLS_RE = /(?<![a-z0-9])(tls|ssl|cipher|certificate|hsts)(?![a-z0-9])/i;
const DATA_EXPOSURE_RE = /exposed credentials|known breach|data breach|cwe-359/i;
const EMAIL_RE = /\b(spf|dmarc|dkim)\b/i;
const DNSSEC_RE = /dnssec|cwe-350/i;
const DNS_RE = /zone transfer|\baxfr\b|\bcaa\b|dns record|dns zone|cwe-538/i;

/** Dedicated recon-section group for a finding, or null if it is not one. */
function reconSectionGroup(blob: string): string | null {
  if (DATA_EXPOSURE_RE.test(blob)) return "Data Exposure";
  if (EMAIL_RE.test(blob)) return "Email Security";
  if (DNSSEC_RE.test(blob)) return "DNSSEC";
  if (DNS_RE.test(blob)) return "DNS";
  return null;
}

/**
 * Human-readable category used as the canonical finding `category` (drives
 * section grouping in the report): DNS/DNSSEC/Email/Data-Exposure get their own
 * named groups, TLS/SSL collapse into "Transport Security", everything else
 * falls back to the OWASP bucket.
 */
function categoryForFinding(bf: BackendFinding): string {
  const blob = `${bf.title ?? ""} ${bf.description ?? ""} ${bf.cwe ?? ""}`;
  const section = reconSectionGroup(blob);
  if (section) return section;
  if (TLS_RE.test(blob)) return "Transport Security";
  return owaspGroupLabel(bf.owasp_category);
}

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

function normalizeSeverity(raw: unknown): CanonicalFinding["ragnarok"]["severity"] {
  const s = String(raw ?? "").toLowerCase();
  return (SEVERITIES.has(s) ? s : "info") as CanonicalFinding["ragnarok"]["severity"];
}

/** Opaque internal evidence-ref ids that must never be surfaced verbatim. */
const OPAQUE_EVIDENCE_REF_RE = /^(?:finding|surf(?:ace)?|ev|evd|evidence|item|row|node)[-_:]?\d+$/i;

function cleanEvidenceRef(ref: unknown): string | null {
  const trimmed = String(ref ?? "").trim();
  if (!trimmed) return null;
  const toolMatch = /^tool:(.+)$/i.exec(trimmed);
  if (toolMatch) return `Detected by: ${toolMatch[1].trim()}`;
  if (OPAQUE_EVIDENCE_REF_RE.test(trimmed)) return null;
  if (/[:_](?:row|item)_?\d+$/i.test(trimmed)) return null;
  if (!/\s/.test(trimmed) && !/^https?:\/\//i.test(trimmed) && !trimmed.includes(".")) return null;
  return trimmed;
}

function pocLines(poc: Record<string, unknown> | null | undefined): string[] {
  if (!poc || typeof poc !== "object") return [];
  const str = (key: string): string => (typeof poc[key] === "string" ? (poc[key] as string).trim() : "");
  const lines: string[] = [];
  const parameter = str("parameter");
  const payload = str("payload");
  const curl = str("curl_command") || str("curl");
  const javascript = str("javascript_code");
  const request = str("request");
  const response = str("response");
  const observedRecord = str("observed_record");
  if (parameter) lines.push(`Parameter: ${parameter}`);
  if (payload) lines.push(`Payload: ${payload}`);
  if (curl) lines.push(`cURL:\n${curl}`);
  if (javascript) lines.push(`Script:\n${javascript}`);
  if (request) lines.push(`REQUEST:\n${request}`);
  if (response) lines.push(`RESPONSE:\n${response}`);
  if (observedRecord) lines.push(`Observed record:\n${observedRecord}`);
  return lines;
}

/** Rich, human-readable evidence summary assembled from meaningful fields. */
function buildEvidenceSummary(bf: BackendFinding): string {
  const lines: string[] = [];
  if (bf.affected_endpoint) lines.push(`Endpoint: ${bf.affected_endpoint}`);
  else if (bf.affected_asset) lines.push(`Asset: ${bf.affected_asset}`);
  if (bf.affected_parameter) lines.push(`Parameter: ${bf.affected_parameter}`);
  if (bf.http_method) lines.push(`Method: ${bf.http_method}`);
  if (typeof bf.response_status === "number") lines.push(`Response status: ${bf.response_status}`);
  if (bf.tool_name) lines.push(`Tool: ${bf.tool_name}${bf.tool_version ? ` ${bf.tool_version}` : ""}`);
  if (bf.tool_command) lines.push(`Command:\n${bf.tool_command}`);
  if (bf.observed_impact) lines.push(`Observed impact: ${bf.observed_impact}`);
  lines.push(...pocLines(bf.proof_of_concept));
  if (bf.raw_request) lines.push(`REQUEST:\n${bf.raw_request}`);
  if (bf.raw_response) lines.push(`RESPONSE:\n${bf.raw_response}`);
  if (bf.tool_output_excerpt) lines.push(`Scanner output:\n${bf.tool_output_excerpt}`);
  if (bf.verification_command) lines.push(`Verify:\n${bf.verification_command}`);
  const refs = (Array.isArray(bf.evidence_refs) ? bf.evidence_refs : [])
    .map(cleanEvidenceRef)
    .filter((r): r is string => Boolean(r));
  lines.push(...refs);
  return lines.join("\n");
}

function hostFromEndpoint(endpoint: string | null | undefined): string | null {
  if (!endpoint) return null;
  const host = normalizeHostname(endpoint);
  return host || null;
}

/** Turn one backend finding into a Ragnarøk canonical finding. */
function toCanonicalFinding(bf: BackendFinding, index: number, targetHost: string): CanonicalFinding {
  const id = (bf.finding_id && String(bf.finding_id)) || `argus-${index + 1}`;
  const tool = (bf.tool_name && bf.tool_name.trim()) || "ARGUS";
  const host = hostFromEndpoint(bf.affected_endpoint) || hostFromEndpoint(bf.affected_asset) || targetHost;
  const url = bf.affected_endpoint && /^https?:\/\//i.test(bf.affected_endpoint) ? bf.affected_endpoint : null;
  const cwe = bf.cwe ? [bf.cwe] : [];
  const owasp = bf.owasp_category ? [bf.owasp_category] : [];
  const tags = [bf.tool_name, bf.confidence].filter((t): t is string => Boolean(t && String(t).trim()));

  return {
    id,
    ragnarok: {
      title: bf.title || "Untitled finding",
      description: bf.description || bf.title || "",
      summary: bf.description || null,
      severity: normalizeSeverity(bf.severity),
      status: "open",
      category: categoryForFinding(bf),
      impact: bf.observed_impact || null,
      recommendation: bf.applicability_notes || bf.reproducible_steps || null,
      riskScore: typeof bf.cvss === "number" ? bf.cvss : bf.adversarial_score ?? null,
    },
    source: {
      id: id,
      name: tool,
      type: bf.evidence_type || null,
      findingId: bf.finding_id || null,
    },
    target: {
      host,
      hostname: host,
      url,
      path: bf.affected_endpoint && !url ? bf.affected_endpoint : null,
      resource: bf.affected_parameter || null,
    },
    classification: {
      owasp,
      cwe,
      cve: [],
      tags,
    },
    evidence: {
      summary: buildEvidenceSummary(bf) || null,
      matcher: bf.tool_name || null,
      matchedAt: bf.affected_endpoint || bf.affected_asset || null,
      extractedResults: bf.tool_output_excerpt ? [bf.tool_output_excerpt] : [],
      assessmentMethod: bf.tool_name ? [bf.tool_name] : [],
    },
    remediation: {
      solution: bf.applicability_notes || bf.reproducible_steps || null,
      steps: [],
      validation: bf.verification_command || null,
    },
    metadata: { synthetic: false },
  };
}

function toStringList(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.filter((x): x is string => typeof x === "string") : [];
}

/**
 * Build the canonical findings payload the Ragnarøk report model consumes from a
 * backend findings list (+ optional report summary). The returned payload is fed
 * straight into `resultsFromCanonical(payload, tier, target)`.
 */
export function backendToCanonicalPayload(
  findings: BackendFinding[],
  report: BackendReport | null,
  target: string
): DemoFindingsPayload {
  const targetHost = normalizeHostname(target);
  const canonical = findings.map((bf, i) => toCanonicalFinding(bf, i, targetHost));
  const technologies = toStringList(report?.technologies).length
    ? toStringList(report?.technologies)
    : toStringList(report?.summary?.technologies);

  const bySeverity: Record<string, number> = {};
  for (const f of canonical) {
    bySeverity[f.ragnarok.severity] = (bySeverity[f.ragnarok.severity] ?? 0) + 1;
  }

  return {
    agent: { name: "ARGUS", assessmentType: "external" },
    summary: {
      total: canonical.length,
      open: canonical.length,
      bySeverity,
      sourceDerived: canonical.length,
      syntheticDemo: 0,
      assessmentBasis: "ARGUS automated external assessment",
    },
    frameworks: technologies.map((name) => ({ name })),
    findings: canonical,
  };
}
