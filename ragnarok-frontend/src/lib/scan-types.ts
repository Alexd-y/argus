import type { ScanTier } from "@/lib/scan-tiers";
import type { ScanResults } from "@/lib/scan-results";
import type { ScanQuota } from "@/lib/scan-quota";
import type { ScanComparison } from "@/lib/scan-diff";

export type ScanStatus = "pending" | "running" | "complete" | "failed";

export type ScanErrorCode = "unpublished" | "findings_unavailable" | "scanner_error";

export interface ScanData {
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
  quota: ScanQuota | null;
  comparison?: ScanComparison | null;
  emailNotifications?: boolean;
  createdAt: string;
  completedAt: string | null;
}
