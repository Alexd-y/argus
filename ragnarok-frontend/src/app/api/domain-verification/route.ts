import { NextRequest, NextResponse } from "next/server";
import {
  createVerification,
  getVerification,
  markVerificationVerified,
  revokeVerification,
  verificationTokenMatches,
} from "@/lib/verification-store";
import { verifyOwnershipToken } from "@/lib/verify-ownership";
import {
  isDomainVerificationDisabled,
  normalizeHostname,
  verificationFileUrl,
  VERIFICATION_RELATIVE_HOST,
} from "@/lib/domain-verification";
import { isValidEmail, validateTarget } from "@/lib/validation";
import { LIMITS, clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  try {
    const { target, email, verificationId, token } = await req.json();

    if (!target || typeof target !== "string") {
      return NextResponse.json({ error: "Target is required" }, { status: 400 });
    }

    if (!email || typeof email !== "string" || !isValidEmail(email)) {
      return NextResponse.json({ error: "Valid email is required" }, { status: 400 });
    }

    const targetCheck = validateTarget(target.trim());
    if (!targetCheck.valid) {
      return NextResponse.json({ error: targetCheck.message || "Enter a valid domain or URL" }, { status: 400 });
    }

    const limited = await rateLimit(
      `verify:ip:${clientIp(req)}`,
      LIMITS.verificationPerIp.limit,
      LIMITS.verificationPerIp.windowMs
    );
    if (limited) return limited;

    // Re-admit a client-presented (verificationId, token) only when the token
    // matches the server-derived token for this (target,email) — a client token
    // is never trusted as proof. A forged/mismatched token is ignored and a
    // fresh server-issued record is created instead.
    const existing =
      typeof verificationId === "string" && verificationTokenMatches(target, email, token)
        ? { id: verificationId, token: String(token) }
        : undefined;

    const verification = await createVerification(target, email, existing);

    // Test-stand bypass: skip ownership proof entirely and treat the target as
    // verified so the scan can start. Gated by DISABLE_DOMAIN_VERIFICATION.
    if (isDomainVerificationDisabled()) {
      await markVerificationVerified(verification.id);
      return NextResponse.json({
        required: false,
        alreadyVerified: true,
        verificationId: verification.id,
        method: "bypass",
      });
    }

    const published = await verifyOwnershipToken(verification.target, verification.token);
    if (published.verified) {
      await markVerificationVerified(verification.id);
      return NextResponse.json({
        required: false,
        alreadyVerified: true,
        verificationId: verification.id,
        method: published.method,
      });
    }

    // Ownership is NOT proven in this request: lapse any stale `verified` flag so
    // the id we hand back can never be replayed through `isVerificationValid`.
    // `createVerification` may have returned an already-verified record (a prior
    // owner's), and the caller here has proven nothing.
    await revokeVerification(verification.id);

    return NextResponse.json({
      required: true,
      verificationId: verification.id,
      recordHost: verification.recordHost,
      recordValue: verification.token,
      target: verification.target,
      relativeHost: VERIFICATION_RELATIVE_HOST,
      fileUrl: verificationFileUrl(verification.target),
    });
  } catch (error) {
    console.error("[ragnarok] Failed to create verification:", error);
    return NextResponse.json({ error: "Failed to create verification" }, { status: 500 });
  }
}

export async function GET(req: NextRequest) {
  const id = req.nextUrl.searchParams.get("id");
  if (!id) {
    return NextResponse.json({ error: "Verification ID is required" }, { status: 400 });
  }

  const record = await getVerification(id);
  if (!record) {
    return NextResponse.json({ error: "Verification not found" }, { status: 404 });
  }

  return NextResponse.json({
    verificationId: record.id,
    recordHost: record.recordHost,
    recordValue: record.token,
    target: record.target,
    verified: record.verified,
    relativeHost: VERIFICATION_RELATIVE_HOST,
    hostname: normalizeHostname(record.target),
    fileUrl: verificationFileUrl(record.target),
  });
}
