import { randomUUID } from "crypto";
import { after } from "next/server";
import { getStore } from "./db/store";
import type { ScanTier } from "./scan-tiers";
import { SCAN_STAGES, includesDarkWebMonitoring, isPaidTier, isScanUnlocked } from "./scan-tiers";
import { lockFindings, type ScanResults } from "./scan-results";
import { isFindingsPayload, payloadCoversTarget, resultsFromCanonical } from "./live-findings";
import { loadPublishedFindings } from "./findings-source";
import {
  activateSubscription,
  getScanQuota,
  refundCredit,
  type BillingRefs,
} from "./entitlements";
import type { QuotaSource } from "./scan-quota";
import { compareScanResults, type ScanComparison } from "./scan-diff";
import { isEmailDeliveryEnabled, sendScanCompleteEmail } from "./email";
import type { ScanErrorCode, ScanStatus } from "./scan-types";
import {
  isBackendProxyEnabled,
  proxyCreateScan,
  proxyGetScanStatus,
  proxyGetScanFindings,
  proxyGetScanReport,
  proxyGetScanReportDoc,
  type BackendReport,
} from "./backend/client";
import { backendStatusToProgress, backendToCanonicalPayload } from "./backend/adapt";

export interface ScanRecord {
  id: string;
  target: string;
  email: string;
  tier: ScanTier;
  status: ScanStatus;
  stage: string;
  stageIndex: number;
  progress: number;
  error: string | null;
  errorCode?: ScanErrorCode | null;
  results: ScanResults | null;
  parentScanId: string | null;
  darkWebMonitoring: boolean;
  paid: boolean;
  quotaCharged: boolean;
  quotaSource: QuotaSource | null;
  /** When set, this scan is driven by the real ARGUS backend (not the demo lifecycle). */
  backendScanId?: string | null;
  createdAt: string;
  completedAt: string | null;
  emailSentAt?: string | null;
}

export interface CreateScanInput {
  target: string;
  email: string;
  tier: ScanTier;
  parentScanId?: string;
  darkWebMonitoring?: boolean;
  paid?: boolean;
  quotaCharged?: boolean;
  quotaSource?: QuotaSource | null;
}

const START_DELAY_MS = 500;

/** Past this much wall-clock with the backend status endpoint unreachable, a
 * backend-driven scan is declared failed instead of polling 'running' forever.
 * Set generously beyond the deepest backend budget (deep ~4h) so only a genuine
 * stall trips it, never a normal long scan. */
const BACKEND_STALL_MS = 8 * 60 * 60 * 1000;

const TIER_STAGE_MS: Record<ScanTier, number> = {
  free: 8000,
  standard: 12000,
  premium: 16000,
};

function runtimeMs(tier: ScanTier): number {
  return START_DELAY_MS + TIER_STAGE_MS[tier] * SCAN_STAGES.length;
}

function isFinished(scan: ScanRecord): boolean {
  return scan.status === "complete" || scan.status === "failed";
}

function shouldSimulateFailure(target: string): boolean {
  return target.toLowerCase().includes("fail-scan");
}

export async function createScan(input: CreateScanInput): Promise<ScanRecord> {
  const scan: ScanRecord = {
    id: randomUUID(),
    target: input.target,
    email: input.email,
    tier: input.tier,
    status: "pending",
    stage: SCAN_STAGES[0],
    stageIndex: 0,
    progress: 0,
    error: null,
    errorCode: null,
    results: null,
    parentScanId: input.parentScanId ?? null,
    darkWebMonitoring: includesDarkWebMonitoring(input.tier, input.darkWebMonitoring),
    paid: input.paid ?? input.tier === "free",
    quotaCharged: input.quotaCharged ?? false,
    quotaSource: input.quotaSource ?? null,
    createdAt: new Date().toISOString(),
    completedAt: null,
    emailSentAt: null,
  };

  await getStore().put("scans", scan.id, scan);

  // Real backend path: trigger an actual ARGUS scan and record its id. Progress,
  // findings and the report are then sourced from the backend via getScan().
  // The local record is still kept so Stripe/quota/retest/scan-diff keep working.
  if (isBackendProxyEnabled()) {
    try {
      const created = await proxyCreateScan({
        target: scan.target,
        email: scan.email,
        tier: scan.tier,
        darkWebMonitoring: scan.darkWebMonitoring,
      });
      const withBackend = await getStore().update<ScanRecord>("scans", scan.id, (current) => ({
        ...current,
        backendScanId: created.scan_id,
        status: "running",
        stage: SCAN_STAGES[0],
      }));
      return withBackend ?? { ...scan, backendScanId: created.scan_id, status: "running" };
    } catch (error) {
      // Backend unreachable/rejected → fall back to the self-contained demo
      // lifecycle so the scan still resolves rather than hanging.
      console.error("[ragnarok] Backend scan create failed; using demo lifecycle:", error);
    }
  }

  scheduleCompletion(scan);
  return scan;
}

/**
 * Finishes the scan after the request returns so completion (and the email) does not depend on
 * the browser polling. Polling via `getScan` finalizes it too, whichever happens first.
 */
function scheduleCompletion(scan: ScanRecord): void {
  const wait = shouldSimulateFailure(scan.target) ? 3000 : runtimeMs(scan.tier);
  after(async () => {
    await new Promise((resolve) => setTimeout(resolve, wait + 250));
    await getScan(scan.id);
  });
}

/** Raw stored record, without advancing progress. */
export async function getStoredScan(id: string): Promise<ScanRecord | null> {
  return getStore().get<ScanRecord>("scans", id);
}

/** Returns the scan with progress derived from elapsed time, finalizing it once its runtime has passed. */
export async function getScan(id: string): Promise<ScanRecord | null> {
  const scan = await getStoredScan(id);
  if (!scan || isFinished(scan)) return scan;

  // Real ARGUS backend drives this scan's progress and finalization.
  if (scan.backendScanId) return getBackendScan(scan);

  const elapsed = Date.now() - new Date(scan.createdAt).getTime();
  if (shouldSimulateFailure(scan.target)) {
    if (elapsed < 3000) return { ...scan, status: "running" };
    return finalizeScan(scan, {
      ok: false,
      code: "scanner_error",
      message: "Scanner encountered an error while assessing the target. Please retry or contact support.",
    });
  }

  if (elapsed < runtimeMs(scan.tier)) {
    const position = Math.max(0, (elapsed - START_DELAY_MS) / TIER_STAGE_MS[scan.tier]);
    const stageIndex = Math.min(SCAN_STAGES.length - 1, Math.floor(position));
    return {
      ...scan,
      status: elapsed < START_DELAY_MS ? "pending" : "running",
      stage: SCAN_STAGES[stageIndex],
      stageIndex,
      progress: Math.min(99, Math.round((position / SCAN_STAGES.length) * 100)),
    };
  }

  return finalizeScan(scan, await loadOutcome(scan));
}

/**
 * Reflects the real ARGUS backend scan state. Returns a running view with live
 * progress while the backend is working, and finalizes (persisting results +
 * firing the completion email) once the backend reports completion or failure.
 */
async function getBackendScan(scan: ScanRecord): Promise<ScanRecord> {
  const backendId = scan.backendScanId as string;
  const raw = await proxyGetScanStatus(backendId);
  if (!raw) {
    // Transient backend error: keep showing progress, don't finalize — unless the
    // status endpoint has been unreachable well past any plausible backend runtime,
    // in which case surface a failure (and refund) rather than hang 'running' forever.
    const elapsed = Date.now() - new Date(scan.createdAt).getTime();
    if (elapsed > BACKEND_STALL_MS) {
      return finalizeScan(scan, {
        ok: false,
        code: "scanner_error",
        message: "The scan backend stopped responding for this scan. Please retry.",
      });
    }
    return { ...scan, status: scan.status === "pending" ? "pending" : "running" };
  }

  const p = backendStatusToProgress(raw);
  if (p.status === "failed") {
    return finalizeScan(scan, {
      ok: false,
      code: "scanner_error",
      message: p.error || "The scan backend reported a failure for this target.",
    });
  }
  if (p.status !== "complete") {
    return { ...scan, status: p.status, stage: p.stage, stageIndex: p.stageIndex, progress: p.progress };
  }
  // Backend says complete. If the findings can't be loaded right now (a transient
  // blip on the completion-moment fetch), keep the scan running so a later poll
  // retries — don't burn a genuinely-successful scan into a permanent 'failed'.
  const outcome = await loadOutcome(scan);
  if (!outcome.ok && outcome.transient) {
    return { ...scan, status: "running", stage: p.stage, stageIndex: p.stageIndex, progress: p.progress };
  }
  return finalizeScan(scan, outcome);
}

type ScanOutcome =
  | { ok: true; results: ScanResults }
  | { ok: false; code: ScanErrorCode; message: string; transient?: boolean };

/** A valid, clean (zero-finding) backend result so a successful scan with no
 * issues renders the success view instead of an error. */
function emptyBackendResults(tier: ScanTier, report: BackendReport | null): ScanResults {
  const technologies =
    report && Array.isArray(report.technologies)
      ? (report.technologies as unknown[]).filter((t): t is string => typeof t === "string")
      : [];
  const isFree = tier === "free";
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    passed: 0,
    technologies: technologies.length ? technologies : ["HTTPS"],
    sslIssues: isFree ? null : 0,
    headerIssues: isFree ? null : 0,
    subdomains: tier === "premium" ? [] : null,
    leaksFound: false,
    leaks: [],
    findings: [],
    totalFindings: 0,
  };
}

/** Build the scan outcome from the real ARGUS backend findings + report. */
async function loadBackendOutcome(scan: ScanRecord): Promise<ScanOutcome> {
  const backendId = scan.backendScanId as string;
  const [findingsRes, report, canonicalDoc] = await Promise.all([
    proxyGetScanFindings(backendId),
    proxyGetScanReport(backendId),
    proxyGetScanReportDoc(backendId, scan.tier),
  ]);

  // Preferred path (FE-DATA-01): the clean Ragnarøk 2.1.0 machine export carries
  // the findings AND the subdomains / dark-web / framework data that the flat
  // /findings list drops. Feed it straight through resultsFromCanonical — the
  // same mapper the published/sample path uses — so real scans populate the same
  // fields as the reference documents.
  if (isFindingsPayload(canonicalDoc) && payloadCoversTarget(canonicalDoc, scan.target)) {
    try {
      return { ok: true, results: resultsFromCanonical(canonicalDoc, scan.tier, scan.target) };
    } catch (error) {
      // The 2.1.0 doc was present but produced no mappable findings for the
      // target; fall through to the flat-findings path rather than failing.
      console.error(`[ragnarok] 2.1.0 export unmappable for ${scan.target}; using flat findings:`, error);
    }
  }

  if (!findingsRes.ok) {
    // Transient fetch failure (5xx / timeout / network). Marked transient so
    // getBackendScan keeps the scan running and retries on the next poll instead
    // of finalizing a successful backend scan as permanently failed.
    return {
      ok: false,
      code: "findings_unavailable",
      message: "Could not load the findings for this scan right now. Please retry shortly.",
      transient: true,
    };
  }
  if (findingsRes.findings.length === 0) {
    return { ok: true, results: emptyBackendResults(scan.tier, report) };
  }
  try {
    const payload = backendToCanonicalPayload(findingsRes.findings, report, scan.target);
    return { ok: true, results: resultsFromCanonical(payload, scan.tier, scan.target) };
  } catch (error) {
    console.error(`[ragnarok] Could not map backend findings for ${scan.target}:`, error);
    return {
      ok: false,
      code: "findings_unavailable",
      message: "The findings for this scan could not be read. Please retry or contact support.",
    };
  }
}

async function loadOutcome(scan: ScanRecord): Promise<ScanOutcome> {
  if (scan.backendScanId) return loadBackendOutcome(scan);

  const findings = await loadPublishedFindings(scan.target);
  if (findings.kind === "unpublished") {
    return {
      ok: false,
      code: "unpublished",
      message: `There is no published Ragnarøk assessment for ${scan.target} yet.`,
    };
  }
  if (findings.kind === "unavailable") {
    console.error(`[ragnarok] Findings unavailable for ${scan.target}: ${findings.reason}`);
    return {
      ok: false,
      code: "findings_unavailable",
      message: "Could not load the published findings for this target right now. Please retry shortly.",
    };
  }
  try {
    return { ok: true, results: resultsFromCanonical(findings.payload, scan.tier, scan.target) };
  } catch (error) {
    console.error(`[ragnarok] Could not map findings for ${scan.target}:`, error);
    return {
      ok: false,
      code: "findings_unavailable",
      message: "The published findings for this target could not be read. Please retry or contact support.",
    };
  }
}

async function finalizeScan(scan: ScanRecord, outcome: ScanOutcome): Promise<ScanRecord> {
  let transitioned = false;
  let refund: QuotaSource | null = null;
  const completedAt = new Date().toISOString();
  const lastStage = SCAN_STAGES.length - 1;

  const updated = await getStore().update<ScanRecord>("scans", scan.id, (current) => {
    if (isFinished(current)) return undefined;
    transitioned = true;
    if (outcome.ok) {
      return {
        ...current,
        status: "complete",
        stage: SCAN_STAGES[lastStage],
        stageIndex: lastStage,
        progress: 100,
        results: outcome.results,
        completedAt,
      };
    }
    refund = current.quotaCharged ? current.quotaSource : null;
    return {
      ...current,
      status: "failed",
      error: outcome.message,
      errorCode: outcome.code,
      completedAt,
      quotaCharged: false,
      quotaSource: null,
    };
  });

  if (!updated) return scan;
  if (!transitioned) return updated;

  if (refund) await refundCredit({ email: updated.email, target: updated.target, quotaSource: refund });

  if (updated.status === "complete" && (await sendScanCompleteEmail(updated))) {
    const sentAt = new Date().toISOString();
    await getStore().update<ScanRecord>("scans", updated.id, (current) => ({ ...current, emailSentAt: sentAt }));
    return { ...updated, emailSentAt: sentAt };
  }
  return updated;
}

export async function updateScan(id: string, updates: Partial<ScanRecord>): Promise<ScanRecord | null> {
  return getStore().update<ScanRecord>("scans", id, (current) => ({ ...current, ...updates }));
}

export async function markScanPaid(id: string, billing: BillingRefs = {}): Promise<ScanRecord | null> {
  const updated = await getStore().update<ScanRecord>("scans", id, (current) =>
    current.paid ? undefined : { ...current, paid: true, quotaCharged: true, quotaSource: "included" }
  );
  if (updated && isPaidTier(updated.tier)) {
    await activateSubscription(updated, billing);
  }
  return updated;
}

export { isScanUnlocked } from "./scan-tiers";

function sanitizeResultsForResponse(scan: ScanRecord) {
  if (!scan.results) return null;
  if (isScanUnlocked(scan)) return scan.results;
  return lockFindings(scan.results);
}

async function comparisonFor(scan: ScanRecord): Promise<ScanComparison | null> {
  if (!scan.parentScanId || scan.status !== "complete" || !scan.results || !isScanUnlocked(scan)) return null;
  const parent = await getStoredScan(scan.parentScanId);
  if (!parent?.results || parent.status !== "complete" || !parent.completedAt) return null;
  if (parent.target !== scan.target || parent.email !== scan.email) return null;
  return {
    diff: compareScanResults(parent.results, scan.results),
    previousCompletedAt: parent.completedAt,
  };
}

export async function toScanResponse(scan: ScanRecord) {
  return {
    id: scan.id,
    target: scan.target,
    email: scan.email,
    tier: scan.tier,
    status: scan.status,
    stage: scan.stage,
    stageIndex: scan.stageIndex,
    progress: scan.progress,
    error: scan.error,
    errorCode: scan.errorCode ?? null,
    results: sanitizeResultsForResponse(scan),
    parentScanId: scan.parentScanId,
    darkWebMonitoring: scan.darkWebMonitoring,
    paid: scan.paid,
    quota: await getScanQuota(scan),
    comparison: await comparisonFor(scan),
    emailNotifications: isEmailDeliveryEnabled(),
    createdAt: scan.createdAt,
    completedAt: scan.completedAt,
  };
}
