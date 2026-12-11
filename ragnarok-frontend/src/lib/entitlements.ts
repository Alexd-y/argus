import { getStore } from "./db/store";
import type { ScanTier } from "./scan-tiers";
import { MAX_EXTRA_SCANS, getScansPerPeriod, isPaidTier } from "./scan-tiers";
import {
  addOneMonth,
  quotaSnapshot,
  rollPeriod,
  type Entitlement,
  type QuotaSource,
  type ScanQuota,
  type SubscriptionStatus,
} from "./scan-quota";

interface ScanOwner {
  email: string;
  target: string;
  tier: ScanTier;
}

export interface BillingRefs {
  stripeSubscriptionId?: string | null;
  stripeCustomerId?: string | null;
}

function entitlementKey(email: string, target: string): string {
  return `${email.trim().toLowerCase()}::${target.trim().toLowerCase()}`;
}

function newEntitlement(owner: ScanOwner, usedThisPeriod: number, billing: BillingRefs = {}): Entitlement {
  const now = new Date();
  return {
    email: owner.email.trim().toLowerCase(),
    target: owner.target.trim().toLowerCase(),
    tier: owner.tier,
    usedThisPeriod,
    bonusCredits: 0,
    bonusUsedThisPeriod: 0,
    periodStart: now.toISOString(),
    periodEnd: addOneMonth(now).toISOString(),
    stripeSubscriptionId: billing.stripeSubscriptionId ?? null,
    stripeCustomerId: billing.stripeCustomerId ?? null,
    status: "active",
  };
}

/** Creates the entitlement if missing, rolls the period if due, then applies `mutate` atomically. */
async function withEntitlement(
  owner: ScanOwner,
  initialUsed: number,
  mutate: (current: Entitlement) => Entitlement | undefined = () => undefined,
  billing?: BillingRefs
): Promise<Entitlement> {
  const store = getStore();
  const key = entitlementKey(owner.email, owner.target);
  await store.insertIfAbsent("entitlements", key, newEntitlement(owner, initialUsed, billing));
  const updated = await store.update<Entitlement>("entitlements", key, (current) => {
    const rolled = rollPeriod(current);
    const base = rolled ?? current;
    return mutate(base) ?? rolled;
  });
  if (!updated) throw new Error("Entitlement disappeared during update");
  return updated;
}

export async function getEntitlement(email: string, target: string): Promise<Entitlement | null> {
  const store = getStore();
  const key = entitlementKey(email, target);
  return store.update<Entitlement>("entitlements", key, (current) => rollPeriod(current));
}

export async function getScanQuota(scan: ScanOwner & { paid: boolean }): Promise<ScanQuota | null> {
  if (!isPaidTier(scan.tier) || !scan.paid) return null;
  return quotaSnapshot(await withEntitlement(scan, 1));
}

export async function activateSubscription(scan: ScanOwner, billing: BillingRefs = {}): Promise<ScanQuota> {
  const entitlement = await withEntitlement(
    scan,
    1,
    (current) => {
      const subscriptionId = billing.stripeSubscriptionId ?? current.stripeSubscriptionId;
      const customerId = billing.stripeCustomerId ?? current.stripeCustomerId ?? null;
      if (subscriptionId === current.stripeSubscriptionId && customerId === (current.stripeCustomerId ?? null)) {
        return undefined;
      }
      return { ...current, stripeSubscriptionId: subscriptionId, stripeCustomerId: customerId, status: "active" };
    },
    billing
  );
  return quotaSnapshot(entitlement);
}

export type ConsumeResult =
  | { ok: true; source: QuotaSource }
  | { ok: false; reason: "quota_exceeded" | "subscription_inactive" };

export async function consumeCredit(scan: ScanOwner): Promise<ConsumeResult> {
  let result: ConsumeResult = { ok: false, reason: "quota_exceeded" };
  await withEntitlement(scan, 0, (current) => {
    if ((current.status ?? "active") !== "active") {
      result = { ok: false, reason: "subscription_inactive" };
      return undefined;
    }
    if (current.usedThisPeriod < getScansPerPeriod(current.tier)) {
      result = { ok: true, source: "included" };
      return { ...current, usedThisPeriod: current.usedThisPeriod + 1 };
    }
    if (current.bonusCredits > 0) {
      result = { ok: true, source: "bonus" };
      return {
        ...current,
        bonusCredits: current.bonusCredits - 1,
        bonusUsedThisPeriod: current.bonusUsedThisPeriod + 1,
      };
    }
    result = { ok: false, reason: "quota_exceeded" };
    return undefined;
  });
  return result;
}

export async function refundCredit(scan: {
  email: string;
  target: string;
  quotaSource: QuotaSource | null;
}): Promise<void> {
  if (!scan.quotaSource) return;
  const source = scan.quotaSource;
  await getStore().update<Entitlement>("entitlements", entitlementKey(scan.email, scan.target), (current) =>
    source === "included"
      ? { ...current, usedThisPeriod: Math.max(0, current.usedThisPeriod - 1) }
      : {
          ...current,
          bonusUsedThisPeriod: Math.max(0, current.bonusUsedThisPeriod - 1),
          bonusCredits: current.bonusCredits + 1,
        }
  );
}

export async function addBonusCredits(
  scan: ScanOwner,
  quantity: number,
  checkoutSessionId?: string
): Promise<ScanQuota> {
  if (checkoutSessionId) {
    const first = await getStore().insertIfAbsent("processed_checkouts", checkoutSessionId, {
      processedAt: new Date().toISOString(),
    });
    if (!first) return quotaSnapshot(await withEntitlement(scan, getScansPerPeriod(scan.tier)));
  }

  const entitlement = await withEntitlement(scan, getScansPerPeriod(scan.tier), (current) => {
    const room = Math.max(0, MAX_EXTRA_SCANS - (current.bonusCredits + current.bonusUsedThisPeriod));
    const grant = Math.min(Math.max(1, quantity), room);
    if (grant <= 0) return undefined;
    return { ...current, bonusCredits: current.bonusCredits + grant };
  });
  return quotaSnapshot(entitlement);
}

async function updateBySubscriptionId(
  subscriptionId: string,
  mutate: (current: Entitlement) => Entitlement | undefined
): Promise<number> {
  const store = getStore();
  const matches = await store.findWhere<Entitlement>("entitlements", { stripeSubscriptionId: subscriptionId });
  for (const match of matches) {
    await store.update<Entitlement>("entitlements", entitlementKey(match.email, match.target), mutate);
  }
  return matches.length;
}

export async function resetPeriodBySubscriptionId(subscriptionId: string): Promise<void> {
  await updateBySubscriptionId(subscriptionId, (current) => {
    const now = new Date();
    return {
      ...current,
      usedThisPeriod: 0,
      bonusUsedThisPeriod: 0,
      periodStart: now.toISOString(),
      periodEnd: addOneMonth(now).toISOString(),
      status: "active",
    };
  });
}

export async function setSubscriptionStatus(subscriptionId: string, status: SubscriptionStatus): Promise<number> {
  return updateBySubscriptionId(subscriptionId, (current) =>
    current.status === status ? undefined : { ...current, status }
  );
}
