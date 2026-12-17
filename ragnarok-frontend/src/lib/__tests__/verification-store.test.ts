import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { expectedVerificationToken, verificationTokenMatches } from "@/lib/verification-store";
import { VERIFICATION_TXT_PREFIX, isVerificationToken } from "@/lib/domain-verification";

// These tests pin the ownership-token derivation: email-binding, host/email
// normalization, the server-secret (HMAC) keying, and the timing-safe match
// guard that gates the recreate paths. Env is cleared per test so the keyed vs
// unkeyed branches are deterministic regardless of the ambient environment.
const SECRET_KEYS = ["DOMAIN_VERIFICATION_SECRET", "BACKEND_API_KEY"] as const;
const saved: Record<string, string | undefined> = {};

beforeEach(() => {
  for (const key of SECRET_KEYS) {
    saved[key] = process.env[key];
    delete process.env[key];
  }
});

afterEach(() => {
  for (const key of SECRET_KEYS) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
});

describe("expectedVerificationToken", () => {
  it("carries the verification prefix and passes isVerificationToken", () => {
    const token = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    expect(token.startsWith(VERIFICATION_TXT_PREFIX)).toBe(true);
    expect(isVerificationToken(token)).toBe(true);
  });

  it("is bound to the email — a different email yields a different token", () => {
    const owner = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    const attacker = expectedVerificationToken("svalbard.ca", "attacker@evil.example");
    expect(owner).not.toBe(attacker);
  });

  it("normalizes host (protocol/www/path) and email case", () => {
    const a = expectedVerificationToken("svalbard.ca", "Owner@Svalbard.ca");
    const b = expectedVerificationToken("https://www.svalbard.ca/scan", "owner@svalbard.ca");
    expect(a).toBe(b);
  });

  it("is stable for identical inputs", () => {
    expect(expectedVerificationToken("svalbard.ca", "owner@svalbard.ca")).toBe(
      expectedVerificationToken("svalbard.ca", "owner@svalbard.ca"),
    );
  });

  it("with a server secret the token is keyed — differs from unkeyed and per-secret", () => {
    const unkeyed = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    process.env.DOMAIN_VERIFICATION_SECRET = "secret-one";
    const keyedOne = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    process.env.DOMAIN_VERIFICATION_SECRET = "secret-two";
    const keyedTwo = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");

    expect(keyedOne).not.toBe(unkeyed);
    expect(keyedTwo).not.toBe(unkeyed);
    expect(keyedOne).not.toBe(keyedTwo); // unpredictable without the secret
    expect(isVerificationToken(keyedOne)).toBe(true);
  });

  it("only DOMAIN_VERIFICATION_SECRET keys the token — the backend API key alone does not (key separation)", () => {
    const unkeyed = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    process.env.BACKEND_API_KEY = "backend-key";
    // The shared backend credential must not silently key the token.
    expect(expectedVerificationToken("svalbard.ca", "owner@svalbard.ca")).toBe(unkeyed);
  });
});

describe("verificationTokenMatches", () => {
  it("accepts the exact server-derived token", () => {
    const token = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    expect(verificationTokenMatches("svalbard.ca", "owner@svalbard.ca", token)).toBe(true);
  });

  it("rejects a token minted for a different email (cross-email replay)", () => {
    // The owner's published token must never satisfy a record for another email.
    const ownerToken = expectedVerificationToken("svalbard.ca", "owner@svalbard.ca");
    expect(verificationTokenMatches("svalbard.ca", "attacker@evil.example", ownerToken)).toBe(false);
  });

  it("rejects wrong, short, empty and non-string tokens", () => {
    expect(verificationTokenMatches("svalbard.ca", "owner@svalbard.ca", "ragnarok-verify=deadbeef")).toBe(false);
    expect(verificationTokenMatches("svalbard.ca", "owner@svalbard.ca", "")).toBe(false);
    expect(verificationTokenMatches("svalbard.ca", "owner@svalbard.ca", null)).toBe(false);
    expect(verificationTokenMatches("svalbard.ca", "owner@svalbard.ca", 12345)).toBe(false);
  });
});
