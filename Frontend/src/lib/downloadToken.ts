import "server-only";
import { createHmac, timingSafeEqual } from "crypto";
import { getBackendApiKey } from "./backendClient";

/**
 * Signed, short-lived, scan-scoped download capability.
 *
 * Security review ("Missing authorization / IDOR" on
 * `GET /api/scans/:id/report` and `/report/bundle.zip`): the public scanner has
 * no user login — the `/scan/:id` results page is a capability URL (whoever
 * holds the scan UUID can view it). Before this gate the download endpoints were
 * ALSO bare capabilities on the raw UUID, so they were directly fetchable by
 * anyone who ever saw the id — in a server log, a `Referer` header, browser
 * history, or a screenshot of an old link — for as long as the scan existed.
 *
 * This binds the download endpoints to a token that (a) only the server can
 * mint (HMAC-SHA256 over `scanId.exp` with a server-only secret), (b) expires,
 * and (c) is scoped to exactly one scan id. A leaked bare URL is therefore no
 * longer a durable report-download capability. The ARGUS backend remains the
 * authorization authority (tenant isolation + tier gate on every path); this is
 * the anti-leak / anti-enumeration layer in front of the proxy.
 *
 * LIMITATION (surfaced, not silently accepted): because the results page itself
 * is unauthenticated by product design, a party who actively loads the page
 * still obtains a fresh token. Fully eliminating the IDOR requires per-user
 * authentication on the scan page — a product decision, flagged rather than made
 * here.
 */

/** Cookie the status route sets and the download routes read. */
export const DOWNLOAD_COOKIE_NAME = "argus_rdl";

/** Token lifetime. Long enough to cover a normal read-then-download session,
 * short enough that a URL/cookie captured in a log does not stay usable. */
export const DOWNLOAD_TOKEN_TTL_SECONDS = 4 * 60 * 60;

function secret(): string {
  const explicit = (process.env.REPORT_DOWNLOAD_TOKEN_SECRET || "").trim();
  if (explicit) return explicit;
  // Fall back to the backend API key the proxy already requires. Whenever a
  // download could succeed at all this value is present, so the gate never
  // fail-opens in a working deployment (and never fail-closes a deployment that
  // could otherwise serve reports).
  return getBackendApiKey() ?? "";
}

/** True when a signing secret is available (always true where the proxy works). */
export function isDownloadTokenConfigured(): boolean {
  return secret().length > 0;
}

function sign(payload: string, key: string): string {
  return createHmac("sha256", key).update(payload).digest("base64url");
}

/**
 * Mint a download token for `scanId`. Returns null only when no secret is
 * configured (a broken deployment that cannot talk to the backend anyway).
 */
export function signScanDownloadToken(
  scanId: string,
  opts?: { ttlSeconds?: number; nowSeconds?: number },
): string | null {
  const key = secret();
  if (!key || !scanId) return null;
  const now = opts?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = now + (opts?.ttlSeconds ?? DOWNLOAD_TOKEN_TTL_SECONDS);
  return `${exp}.${sign(`${scanId}.${exp}`, key)}`;
}

/**
 * Verify a token minted by {@link signScanDownloadToken} for this exact
 * `scanId`, rejecting a tampered expiry (the signature binds it), a token minted
 * for a different scan, and an expired token. Constant-time signature compare.
 */
export function verifyScanDownloadToken(
  token: string | null | undefined,
  scanId: string,
  opts?: { nowSeconds?: number },
): boolean {
  const key = secret();
  if (!key || !token || !scanId) return false;
  const dot = token.indexOf(".");
  if (dot <= 0) return false;
  const exp = Number(token.slice(0, dot));
  const sig = token.slice(dot + 1);
  if (!Number.isInteger(exp) || exp <= 0 || !sig) return false;
  const now = opts?.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (now > exp) return false;
  const expected = sign(`${scanId}.${exp}`, key);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
