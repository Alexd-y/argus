import { createHash, createHmac, randomUUID, timingSafeEqual } from "crypto";
import { getStore } from "./db/store";
import {
  isDomainVerificationDisabled,
  normalizeHostname,
  VERIFICATION_TXT_PREFIX,
  verificationRecordHost,
} from "./domain-verification";

/**
 * Optional, dedicated server-only secret that upgrades the ownership-challenge
 * token to an unpredictable HMAC. Opt-in via DOMAIN_VERIFICATION_SECRET only (a
 * purpose-specific key — deliberately NOT the shared backend API key, to keep
 * key separation). Empty when unset, which selects the legacy unkeyed digest:
 * unchanged behaviour, so enabling the fix needs no re-verification. Setting it
 * makes tokens unpredictable and rotates existing tokens once (owners re-publish
 * and re-verify a single time).
 */
function verificationSecret(): string {
  return (process.env.DOMAIN_VERIFICATION_SECRET || "").trim();
}

/**
 * Server-side ownership-challenge token for (target, email).
 *
 * The token is bound to the normalized (host, email) pair, so a value published
 * for one email can never satisfy a record for a different email. When
 * DOMAIN_VERIFICATION_SECRET is configured the token is an HMAC over that pair —
 * NOT client predictable — so an attacker who knows a target+email (both of
 * which travel in shareable scan links and the scan API) cannot compute the
 * token, pre-publish it, anticipate the owner's token, or drive the recreate
 * paths to mint a record. Without the secret it falls back to the legacy unkeyed
 * digest (defense-in-depth only: the live DNS/file proof and the email-OTP second
 * factor are the real anchors), so the demo and existing records stay valid.
 */
export function expectedVerificationToken(target: string, email: string): string {
  const hostname = normalizeHostname(target);
  const normalizedEmail = email.trim().toLowerCase();
  const message = `ragnarok-verify:${hostname}:${normalizedEmail}`;
  const secret = verificationSecret();
  const digest = secret
    ? createHmac("sha256", secret).update(message).digest("hex").slice(0, 32)
    : createHash("sha256").update(message).digest("hex").slice(0, 32);
  return `${VERIFICATION_TXT_PREFIX}${digest}`;
}

/**
 * Timing-safe check that `token` equals the token the (target, email) pair must
 * use. Gates the /check and create recreate paths: the server never trusts a
 * client-supplied token as proof, it only re-admits a record when the presented
 * token matches the server-derived expected one. Length mismatch short-circuits
 * (token length is fixed and not secret).
 */
export function verificationTokenMatches(target: string, email: string, token: unknown): boolean {
  if (typeof token !== "string") return false;
  const presented = Buffer.from(token);
  const want = Buffer.from(expectedVerificationToken(target, email));
  if (presented.length !== want.length) return false;
  return timingSafeEqual(presented, want);
}

export interface DomainVerificationRecord {
  id: string;
  target: string;
  email: string;
  token: string;
  recordHost: string;
  verified: boolean;
  createdAt: string;
  verifiedAt: string | null;
}

const VERIFICATION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function expiryFor(record: DomainVerificationRecord): Date {
  return new Date(new Date(record.createdAt).getTime() + VERIFICATION_TTL_MS);
}

function newRecord(id: string, hostname: string, email: string): DomainVerificationRecord {
  return {
    id,
    target: hostname,
    email,
    token: expectedVerificationToken(hostname, email),
    recordHost: verificationRecordHost(hostname),
    verified: false,
    createdAt: new Date().toISOString(),
    verifiedAt: null,
  };
}

export async function findVerification(target: string, email: string): Promise<DomainVerificationRecord | null> {
  const matches = await getStore().findWhere<DomainVerificationRecord>("verifications", {
    target: normalizeHostname(target),
    email: email.trim().toLowerCase(),
  });
  if (!matches.length) return null;
  return matches.sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
}

export async function createVerification(
  target: string,
  email: string,
  existing?: { id: string; token: string }
): Promise<DomainVerificationRecord> {
  const hostname = normalizeHostname(target);
  const normalizedEmail = email.trim().toLowerCase();
  const token = expectedVerificationToken(hostname, normalizedEmail);
  const store = getStore();

  const current = await findVerification(hostname, normalizedEmail);
  if (current) {
    if (current.token === token) return current;
    const updated = await store.update<DomainVerificationRecord>("verifications", current.id, (record) => ({
      ...record,
      token,
      verified: false,
      verifiedAt: null,
    }));
    if (updated) return updated;
  }

  if (existing?.id) {
    const restored = newRecord(existing.id, hostname, normalizedEmail);
    if (await store.insertIfAbsent("verifications", restored.id, restored, expiryFor(restored))) {
      return restored;
    }
  }

  const record = newRecord(randomUUID(), hostname, normalizedEmail);
  await store.put("verifications", record.id, record, expiryFor(record));
  return record;
}

/**
 * Always issues a FRESH, UNVERIFIED challenge record (new random id) for
 * `target+email`. Use this — never `createVerification` — when building a 403
 * ownership challenge: `createVerification` returns an already-verified record
 * when one exists (a convenience for returning owners), and handing that id back
 * in a challenge would let a caller replay it straight through `hasOwnershipProof`
 * without completing any verification. The returned id is unverified, so the
 * holder must actually prove ownership (DNS/file) before it passes the gate.
 */
export async function issueVerificationChallenge(
  target: string,
  email: string
): Promise<DomainVerificationRecord> {
  const record = newRecord(randomUUID(), normalizeHostname(target), email.trim().toLowerCase());
  await getStore().put("verifications", record.id, record, expiryFor(record));
  return record;
}

export async function getVerification(id: string): Promise<DomainVerificationRecord | null> {
  return getStore().get<DomainVerificationRecord>("verifications", id);
}

export async function markVerificationVerified(id: string): Promise<DomainVerificationRecord | null> {
  return getStore().update<DomainVerificationRecord>("verifications", id, (record) => ({
    ...record,
    verified: true,
    verifiedAt: new Date().toISOString(),
  }));
}

/**
 * Lapses a stored ownership proof: clears `verified`/`verifiedAt`. Call this
 * whenever a LIVE DNS/file re-check fails, so the store's `verified` flag always
 * reflects current control of the domain. Without it, a record stays `verified`
 * after the owner removes their DNS record, and any caller who knows
 * `(target, email)` (the email is returned by the scan API) could obtain that
 * stale id and replay it straight through `isVerificationValid` /
 * `hasOwnershipProof` — an authorization bypass. No-op if the record is gone.
 */
export async function revokeVerification(id: string): Promise<DomainVerificationRecord | null> {
  return getStore().update<DomainVerificationRecord>("verifications", id, (record) => ({
    ...record,
    verified: false,
    verifiedAt: null,
  }));
}

export async function isVerificationValid(id: string, target: string, email: string): Promise<boolean> {
  const record = await getVerification(id);
  if (!record || !record.verified) return false;
  if (record.token !== expectedVerificationToken(target, email)) return false;
  return record.target === normalizeHostname(target) && record.email === email.trim().toLowerCase();
}

/**
 * Authorization primitive for sensitive, owner-only actions (managing billing,
 * spending a retest credit): the caller must prove control of `(target, email)`
 * with a completed domain-ownership verification. Knowing a scan id is NOT
 * sufficient — scan ids travel in shareable report links and the scan's email is
 * returned by the scan API, so a bearer-capability check would be an IDOR.
 *
 * Returns true iff `verificationId` is a verified record bound to this exact
 * target+email, OR the test-stand bypass (`DISABLE_DOMAIN_VERIFICATION`) is on.
 */
export async function hasOwnershipProof(
  verificationId: unknown,
  target: string,
  email: string
): Promise<boolean> {
  if (isDomainVerificationDisabled()) return true;
  return typeof verificationId === "string" && (await isVerificationValid(verificationId, target, email));
}
