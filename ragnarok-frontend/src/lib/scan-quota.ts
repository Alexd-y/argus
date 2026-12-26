import type { ScanTier } from "./scan-tiers";
import { MAX_EXTRA_SCANS, getScansPerPeriod } from "./scan-tiers";

export type QuotaSource = "included" | "bonus";

/** Mirrors the Stripe subscription state that matters for retests. */
export type SubscriptionStatus = "active" | "past_due" | "canceled";

export interface ScanQuota {
  included: number;
  extra: number;
  extraCap: number;
  used: number;
  remaining: number;
  capacity: number;
  periodEnd: string;
  canRetest: boolean;
  canBuyExtra: boolean;
  subscriptionStatus: SubscriptionStatus;
  canManageBilling: boolean;
}

export interface QuotaSlot {
  index: number;
  extra: boolean;
  used: boolean;
}

export function quotaSlots(quota: ScanQuota): QuotaSlot[] {
  return Array.from({ length: quota.capacity }, (_, index) => ({
    index,
    extra: index >= quota.included,
    used: index < quota.used,
  }));
}

export interface Entitlement {
  email: string;
  target: string;
  tier: ScanTier;
  usedThisPeriod: number;
  bonusCredits: number;
  bonusUsedThisPeriod: number;
  periodStart: string;
  periodEnd: string;
  stripeSubscriptionId: string | null;
  stripeCustomerId?: string | null;
  status?: SubscriptionStatus;
}

export function addOneMonth(from: Date): Date {
  const next = new Date(from);
  next.setMonth(next.getMonth() + 1);
  return next;
}

/** Returns the entitlement rolled forward to the current period, or undefined when no roll is due. */
export function rollPeriod(entitlement: Entitlement, now = Date.now()): Entitlement | undefined {
  let periodStart = new Date(entitlement.periodStart);
  let periodEnd = new Date(entitlement.periodEnd);
  let rolled = false;

  while (now >= periodEnd.getTime()) {
    periodStart = periodEnd;
    periodEnd = addOneMonth(periodStart);
    rolled = true;
  }

  if (!rolled) return undefined;
  return {
    ...entitlement,
    usedThisPeriod: 0,
    bonusUsedThisPeriod: 0,
    periodStart: periodStart.toISOString(),
    periodEnd: periodEnd.toISOString(),
  };
}

export function quotaSnapshot(entitlement: Entitlement): ScanQuota {
  const included = getScansPerPeriod(entitlement.tier);
  const includedRemaining = Math.max(0, included - entitlement.usedThisPeriod);
  const extra = entitlement.bonusCredits + entitlement.bonusUsedThisPeriod;
  const used = entitlement.usedThisPeriod + entitlement.bonusUsedThisPeriod;
  const remaining = includedRemaining + entitlement.bonusCredits;
  const subscriptionStatus = entitlement.status ?? "active";
  const active = subscriptionStatus === "active";
  return {
    included,
    extra,
    extraCap: MAX_EXTRA_SCANS,
    used,
    remaining,
    capacity: included + extra,
    periodEnd: entitlement.periodEnd,
    canRetest: active && remaining > 0,
    canBuyExtra: active && remaining === 0 && extra < MAX_EXTRA_SCANS,
    subscriptionStatus,
    canManageBilling: Boolean(entitlement.stripeCustomerId),
  };
}
