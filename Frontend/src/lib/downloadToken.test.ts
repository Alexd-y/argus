import { beforeAll, describe, expect, it } from "vitest";

// A fixed secret so the HMAC is deterministic regardless of backend env.
beforeAll(() => {
  process.env.REPORT_DOWNLOAD_TOKEN_SECRET = "unit-test-secret";
});

// Imported after env is set; the module reads the secret lazily per call.
import {
  DOWNLOAD_TOKEN_TTL_SECONDS,
  isDownloadTokenConfigured,
  signScanDownloadToken,
  verifyScanDownloadToken,
} from "./downloadToken";

const A = "11111111-1111-1111-1111-111111111111";
const B = "22222222-2222-2222-2222-222222222222";
const NOW = 1_000_000;

describe("report download token (security review — IDOR)", () => {
  it("reports configured when a secret is present", () => {
    expect(isDownloadTokenConfigured()).toBe(true);
  });

  it("verifies a token for the same scan", () => {
    const t = signScanDownloadToken(A, { nowSeconds: NOW })!;
    expect(verifyScanDownloadToken(t, A, { nowSeconds: NOW })).toBe(true);
  });

  it("rejects a token minted for a different scan (the IDOR core)", () => {
    const t = signScanDownloadToken(A, { nowSeconds: NOW })!;
    expect(verifyScanDownloadToken(t, B, { nowSeconds: NOW })).toBe(false);
  });

  it("rejects an expired token but accepts it at the boundary", () => {
    const t = signScanDownloadToken(A, { nowSeconds: NOW })!;
    expect(verifyScanDownloadToken(t, A, { nowSeconds: NOW + DOWNLOAD_TOKEN_TTL_SECONDS })).toBe(true);
    expect(
      verifyScanDownloadToken(t, A, { nowSeconds: NOW + DOWNLOAD_TOKEN_TTL_SECONDS + 1 }),
    ).toBe(false);
  });

  it("rejects a token whose expiry was extended without re-signing", () => {
    const t = signScanDownloadToken(A, { nowSeconds: NOW })!;
    const tamper = `${NOW + DOWNLOAD_TOKEN_TTL_SECONDS * 10}.${t.slice(t.indexOf(".") + 1)}`;
    expect(verifyScanDownloadToken(tamper, A, { nowSeconds: NOW })).toBe(false);
  });

  it("rejects empty / malformed tokens", () => {
    expect(verifyScanDownloadToken("", A, { nowSeconds: NOW })).toBe(false);
    expect(verifyScanDownloadToken(undefined, A, { nowSeconds: NOW })).toBe(false);
    expect(verifyScanDownloadToken("abc", A, { nowSeconds: NOW })).toBe(false);
    expect(verifyScanDownloadToken(`${NOW + 10}.`, A, { nowSeconds: NOW })).toBe(false);
  });
});
