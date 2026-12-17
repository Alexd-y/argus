import { createHash, randomBytes, randomInt, timingSafeEqual } from "crypto";
import { getStore } from "./db/store";
import { getEntitlement } from "./entitlements";
import { quotaSnapshot, type Entitlement, type ScanQuota } from "./scan-quota";
import { isPaidTier, tierCovers, type ScanTier } from "./scan-tiers";
import type { ScanRecord } from "./scans";

/**
 * Domain verification proves control of the domain, not of the email: the verification value is
 * derived from public inputs and stays published. Spending an existing subscription's scans
 * therefore also requires a code sent to that email.
 */

const CODE_TTL_MS = 10 * 60 * 1000;
const GRANT_TTL_MS = 30 * 60 * 1000;
const MAX_ATTEMPTS = 5;

interface SubscriptionConfirmation {
  email: string;
  target: string;
  codeHash: string;
  attempts: number;
  expiresAt: string;
  grantHash: string | null;
}

function hash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function sameHash(a: string, b: string): boolean {
  const left = Buffer.from(a, "hex");
  const right = Buffer.from(b, "hex");
  return left.length === right.length && timingSafeEqual(left, right);
}

function normalize(value: string): string {
  return value.trim().toLowerCase();
}

/** The active subscription this email already has for the target, if it covers `tier`. */
export async function findCoveringSubscription(
  email: string,
  target: string,
  tier: ScanTier
): Promise<Entitlement | null> {
  if (!isPaidTier(tier)) return null;
  const entitlement = await getEntitlement(email, target);
  if (
    !entitlement?.stripeSubscriptionId ||
    (entitlement.status ?? "active") !== "active" ||
    !tierCovers(entitlement.tier, tier)
  ) {
    return null;
  }
  return entitlement;
}

/** Creates (or replaces) the pending code for a verified email and domain. Returns the plain code to send. */
export async function issueSubscriptionCode(verificationId: string, email: string, target: string): Promise<string> {
  const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
  const expiresAt = new Date(Date.now() + CODE_TTL_MS);
  const record: SubscriptionConfirmation = {
    email: normalize(email),
    target: normalize(target),
    codeHash: hash(code),
    attempts: 0,
    expiresAt: expiresAt.toISOString(),
    grantHash: null,
  };
  await getStore().put("subscription_confirmations", verificationId, record, expiresAt);
  return code;
}

export type CodeCheck =
  | { ok: true; grant: string; quota: ScanQuota; tier: ScanTier }
  | { ok: false; reason: "invalid" | "expired" | "too_many_attempts" | "no_subscription" };

type MintOutcome = "ok" | "invalid" | "expired" | "too_many_attempts";

/**
 * Validates a 6-digit code against the pending confirmation for `verificationId`
 * and, on success, stamps a single-use grant on the record. Shared by the
 * subscription scan-spend confirmation and the generic owner confirmation.
 */
async function mintGrantForCode(
  verificationId: string,
  code: string
): Promise<{ outcome: MintOutcome; grant: string; owner: { email: string; target: string } | null }> {
  const store = getStore();
  const grant = randomBytes(24).toString("base64url");
  let outcome: MintOutcome = "expired";
  let owner: { email: string; target: string } | null = null;

  await store.update<SubscriptionConfirmation>("subscription_confirmations", verificationId, (current) => {
    if (Date.parse(current.expiresAt) <= Date.now() || current.grantHash) {
      outcome = "expired";
      return undefined;
    }
    if (current.attempts >= MAX_ATTEMPTS) {
      outcome = "too_many_attempts";
      return undefined;
    }
    if (!/^\d{6}$/.test(code) || !sameHash(hash(code), current.codeHash)) {
      outcome = current.attempts + 1 >= MAX_ATTEMPTS ? "too_many_attempts" : "invalid";
      return { ...current, attempts: current.attempts + 1 };
    }
    outcome = "ok";
    owner = { email: current.email, target: current.target };
    return {
      ...current,
      grantHash: hash(grant),
      expiresAt: new Date(Date.now() + GRANT_TTL_MS).toISOString(),
    };
  });

  return { outcome, grant, owner };
}

export async function confirmSubscriptionCode(
  verificationId: string,
  code: string,
  tier: ScanTier
): Promise<CodeCheck> {
  const { outcome, grant, owner } = await mintGrantForCode(verificationId, code);
  if (outcome !== "ok" || !owner) return { ok: false, reason: outcome === "ok" ? "expired" : outcome };
  const { email, target } = owner;
  const entitlement = await findCoveringSubscription(email, target, tier);
  if (!entitlement) return { ok: false, reason: "no_subscription" };
  return { ok: true, grant, quota: quotaSnapshot(entitlement), tier: entitlement.tier };
}

export type OwnerCodeCheck =
  | { ok: true; grant: string }
  | { ok: false; reason: "invalid" | "expired" | "too_many_attempts" };

/**
 * Generic owner confirmation: validate the emailed code and mint a single-use
 * grant proving control of the verified email — WITHOUT the subscription/quota
 * semantics of confirmSubscriptionCode. Used to authorize owner-only actions
 * (billing portal, retest) as a second factor over replayable domain proof.
 */
export async function confirmOwnerCode(verificationId: string, code: string): Promise<OwnerCodeCheck> {
  const { outcome, grant, owner } = await mintGrantForCode(verificationId, code);
  if (outcome !== "ok" || !owner) return { ok: false, reason: outcome === "ok" ? "expired" : outcome };
  return { ok: true, grant };
}

/** Spends a confirmed grant. Single use: a second call with the same grant returns false. */
export async function redeemSubscriptionGrant(
  verificationId: string,
  grant: string,
  email: string,
  target: string
): Promise<boolean> {
  let redeemed = false;
  await getStore().update<SubscriptionConfirmation>("subscription_confirmations", verificationId, (current) => {
    if (
      !current.grantHash ||
      Date.parse(current.expiresAt) <= Date.now() ||
      current.email !== normalize(email) ||
      current.target !== normalize(target) ||
      !sameHash(hash(grant), current.grantHash)
    ) {
      return undefined;
    }
    redeemed = true;
    return { ...current, grantHash: null, expiresAt: new Date(0).toISOString() };
  });
  return redeemed;
}

/** Most recent unlocked report for this email and target, used to point subscribers at extra-scan purchase. */
export async function latestPaidScanId(email: string, target: string): Promise<string | null> {
  const scans = await getStore().findWhere<ScanRecord>("scans", { target: normalize(target) });
  const owned = scans
    .filter((scan) => scan.paid && normalize(scan.email) === normalize(email))
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return owned[0]?.id ?? null;
}

export function maskEmail(email: string): string {
  const [local, domain] = email.trim().split("@");
  if (!local || !domain) return email;
  return `${local[0]}${"•".repeat(Math.min(Math.max(local.length - 1, 1), 6))}@${domain}`;
}
