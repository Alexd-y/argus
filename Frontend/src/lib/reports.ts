/**
 * ARGUS Reports API - GET /reports?target=X, GET /reports/:id, GET /reports/:id/download.
 */

import { apiFetch, apiUrl } from "./api";
import type { Report } from "./types";
import type { ScanTier } from "./scan-tiers";

/**
 * Ragnarøk report suite (§1 / §5.1): every tier delivers the same three
 * human-facing documents. ``fix_actions`` and ``executive_summary`` are rendered
 * on demand; the machine formats always use ``full_report``.
 */
export type ReportDocument = "fix_actions" | "executive_summary" | "full_report";

export interface ReportDocumentCard {
  readonly id: ReportDocument;
  readonly title: string;
  /** One-line description of what the document is (no fabricated page counts —
   * the real page count depends on findings and is only known after render). */
  readonly description: string;
}

export const REPORT_DOCUMENT_CARDS: readonly ReportDocumentCard[] = [
  {
    id: "fix_actions",
    title: "Fix Actions",
    description: "One card per finding in severity order, with how to fix and validate.",
  },
  {
    id: "executive_summary",
    title: "Executive Summary",
    description: "The short, shareable overview: exposure level, top weaknesses, fix plan.",
  },
  {
    id: "full_report",
    title: "Full Report",
    description: "The complete assessment: findings, target intelligence, appendices.",
  },
] as const;

/** Customer scan tier → Ragnarøk report tier (§0.1): free→midgard, standard→asgard, premium→valhalla. */
export function reportTierForScanTier(tier: ScanTier): "midgard" | "asgard" | "valhalla" {
  if (tier === "premium") return "valhalla";
  if (tier === "standard") return "asgard";
  return "midgard";
}

/**
 * Scan-scoped download URL for one document in one format (§5.1). Routes through
 * the Next proxy (`/api/scans/:id/report`), which forwards auth + tenant to the
 * backend and enforces the tier gate. `document` is required for pdf/html.
 */
export function getScanDocumentDownloadUrl(
  scanId: string,
  opts: { document: ReportDocument; format: "pdf" | "html"; tier: ScanTier },
): string {
  const params = new URLSearchParams({
    format: opts.format,
    document: opts.document,
    tier: reportTierForScanTier(opts.tier),
  });
  return `/api/scans/${encodeURIComponent(scanId)}/report?${params.toString()}`;
}

/** Scan-scoped machine-export URL (JSON / Markdown / CSV) — one flat file per format. */
export function getScanDataExportUrl(
  scanId: string,
  opts: { format: "json" | "md" | "csv"; tier: ScanTier },
): string {
  const params = new URLSearchParams({
    format: opts.format,
    tier: reportTierForScanTier(opts.tier),
  });
  return `/api/scans/${encodeURIComponent(scanId)}/report?${params.toString()}`;
}

/** Scan-scoped ZIP of all nine Ragnarøk files (§5.1). */
export function getScanBundleUrl(scanId: string): string {
  return `/api/scans/${encodeURIComponent(scanId)}/report/bundle`;
}

/** useReport: show when /report is opened without ?target= or ?id= */
export const REPORT_PAGE_REQUIRES_TARGET_OR_ID =
  "No target or report ID provided";

/**
 * Short, user-safe description for report load errors.
 * Does not echo raw API bodies or system messages.
 */
export function getPublicReportUiMessage(
  errorText: string | null | undefined,
): string {
  if (errorText == null || String(errorText).trim() === "") {
    return "Try again later or return to the scanner.";
  }
  const t = errorText.trim();
  if (t === REPORT_PAGE_REQUIRES_TARGET_OR_ID) {
    return "Open this page from the scanner after a scan, or add a target or report ID to the link.";
  }
  const low = t.toLowerCase();
  if (low.includes("not found") || t === "Report not found") {
    return "This report is missing or the link is no longer valid.";
  }
  if (/^request failed \(\d+\)$/i.test(t) || /\bfetch\b/i.test(t)) {
    return "We could not reach the server. Check your connection and try again.";
  }
  return "We could not load the report. Try again or return to the scanner.";
}

export function reportErrorKind(
  errorText: string | null | undefined,
  hasTargetOrId: boolean,
): "missing" | "not_found" | "other" {
  if (!hasTargetOrId) {
    return "missing";
  }
  if (errorText == null) {
    return "other";
  }
  const t = errorText.trim().toLowerCase();
  if (t.includes("not found") || t === "report not found") {
    return "not_found";
  }
  return "other";
}

export async function getReportsByTarget(target: string): Promise<Report[]> {
  const params = new URLSearchParams({ target });
  const reports = await apiFetch<Report[]>(`/reports?${params.toString()}`);
  if (!Array.isArray(reports) || reports.length === 0) {
    throw new Error("Report not found");
  }
  return reports;
}

export async function getReportByTarget(target: string): Promise<Report> {
  const reports = await getReportsByTarget(target);
  return reports[0];
}

/** True when backend marks report artifacts as ready for download (HTML/PDF, etc.). */
export function isReportGenerationReady(
  generationStatus?: string | null,
): boolean {
  return (generationStatus ?? "ready").toLowerCase() === "ready";
}

/**
 * Prefer scan-scoped URL so HTML is always Valhalla tier even when the UI row is another tier.
 * Fallback: Valhalla report row + HTML export.
 */
export function resolveValhallaHtmlReportDownloadUrl(input: {
  scanId?: string | null;
  valhallaReportId?: string | null;
}): string | null {
  const scanId = input.scanId?.trim();
  if (scanId) {
    const params = new URLSearchParams({
      format: "html",
      tier: "valhalla",
    });
    return apiUrl(
      `/scans/${encodeURIComponent(scanId)}/report?${params.toString()}`,
    );
  }
  const rid = input.valhallaReportId?.trim();
  if (rid) {
    return getReportDownloadUrl(rid, "html");
  }
  return null;
}

/** Pick Valhalla-tier row from GET /reports list (same target / tenant). */
export function findValhallaReportRow(reports: Report[]): Report | undefined {
  return reports.find(
    (r) => String(r.tier ?? "").toLowerCase() === "valhalla",
  );
}

export async function getReportById(reportId: string): Promise<Report> {
  return apiFetch<Report>(`/reports/${encodeURIComponent(reportId)}`);
}

export type ReportDownloadFormat =
  | "pdf"
  | "html"
  | "json"
  | "csv"
  | "md"
  | "valhalla_sections.csv"
  // Valhalla mandatory LLM remediation/closure deliverable (per-finding plan +
  // closure conclusion) projected into four parity formats + release manifest.
  | "valhalla_llm_json"
  | "valhalla_llm_md"
  | "valhalla_llm_xml"
  | "valhalla_llm_html"
  | "valhalla_llm_pdf"
  | "valhalla_llm_manifest";

export type GetReportDownloadUrlOptions = {
  /**
   * When true, append `regenerate=true` so the backend skips ReportObject / MinIO
   * cache and rebuilds the export (GET /reports/:id/download).
   */
  readonly regenerate?: boolean;
  /**
   * When true, request `redirect=true` (302 to presigned URL if supported).
   */
  readonly redirect?: boolean;
};

/**
 * Returns download URL for report (opens in new tab or triggers download).
 */
export function getReportDownloadUrl(
  reportId: string,
  format: ReportDownloadFormat = "pdf",
  options?: GetReportDownloadUrlOptions,
): string {
  const params = new URLSearchParams({ format });
  if (options?.regenerate) {
    params.set("regenerate", "true");
  }
  if (options?.redirect) {
    params.set("redirect", "true");
  }
  return apiUrl(
    `/reports/${encodeURIComponent(reportId)}/download?${params.toString()}`,
  );
}
