import { NextRequest, NextResponse } from "next/server";
import {
  createVerification,
  getVerification,
  markVerificationVerified,
  revokeVerification,
  verificationTokenMatches,
} from "@/lib/verification-store";
import { isIpAddress } from "@/lib/domain-verification";
import { verifyOwnershipToken } from "@/lib/verify-ownership";
import { isValidEmail, validateTarget } from "@/lib/validation";
import { LIMITS, clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  try {
    const { verificationId, target, email, token } = await req.json();

    if (!verificationId || typeof verificationId !== "string") {
      return NextResponse.json({ error: "Verification ID is required" }, { status: 400 });
    }

    const limited = await rateLimit(
      `verify:ip:${clientIp(req)}`,
      LIMITS.verificationPerIp.limit,
      LIMITS.verificationPerIp.windowMs
    );
    if (limited) return limited;

    let record = await getVerification(verificationId);

    if (
      !record &&
      typeof target === "string" &&
      validateTarget(target.trim()).valid &&
      typeof email === "string" &&
      isValidEmail(email) &&
      verificationTokenMatches(target, email, token)
    ) {
      // Re-admit a server-issued record (e.g. after an in-memory store restart)
      // only when the presented token matches the one this (target,email) pair
      // must use. The client token is never trusted as proof — createVerification
      // always re-derives the record's token server-side — and a forged or
      // mismatched token falls through to the 404 below instead of minting a
      // verifiable record for an arbitrary pair.
      record = await createVerification(target, email, { id: verificationId, token });
    }

    if (!record) {
      return NextResponse.json({ error: "Verification not found" }, { status: 404 });
    }

    if (isIpAddress(record.target)) {
      return NextResponse.json(
        { verified: false, error: "Ownership verification is only available for domain names." },
        { status: 400 }
      );
    }

    try {
      const result = await verifyOwnershipToken(record.target, record.token);

      if (!result.verified) {
        // Live proof failed now: lapse any stale `verified` flag on this record so
        // a previously-verified id whose DNS/file proof is gone can no longer pass
        // `isVerificationValid` at scan start.
        await revokeVerification(record.id);
        return NextResponse.json(
          {
            verified: false,
            checkedNames: result.checkedNames,
            fileUrl: result.fileUrl,
            error: result.error,
          },
          { status: 400 }
        );
      }

      await markVerificationVerified(record.id);
      return NextResponse.json({
        verified: true,
        verificationId: record.id,
        method: result.method,
        checkedNames: result.checkedNames,
        fileUrl: result.fileUrl,
      });
    } catch {
      return NextResponse.json(
        {
          verified: false,
          error:
            "Could not verify ownership. Confirm the DNS record or file is published and try again in a few minutes.",
        },
        { status: 400 }
      );
    }
  } catch {
    return NextResponse.json({ error: "Verification check failed" }, { status: 500 });
  }
}
