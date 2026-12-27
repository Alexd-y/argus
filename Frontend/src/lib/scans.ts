import { randomUUID } from "crypto";
import { after } from "next/server";
import { getStore } from "./db/store";
import type { ScanTier } from "./scan-tiers";
import { SCAN_STAGES, includesDarkWebMonitoring, isPaidTier, isScanUnlocked } from "./scan-tiers";
import { lockFindings, type ScanResults } from "./scan-results";
import { resultsFromCanonical } from "./live-findings";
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
import { sendScanRequestedNotification } from "./telegram";
import type { ScanErrorCode, ScanStatus } from "./scan-types";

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
  after(() => sendScanRequestedNotification(scan));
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

type ScanOutcome = { ok: true; results: ScanResults } | { ok: false; code: ScanErrorCode; message: string };

async function loadOutcome(scan: ScanRecord): Promise<ScanOutcome> {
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
