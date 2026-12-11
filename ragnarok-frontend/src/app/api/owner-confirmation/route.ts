import { NextRequest, NextResponse } from "next/server";
import { getVerification } from "@/lib/verification-store";
import { issueSubscriptionCode, maskEmail } from "@/lib/subscription-confirmation";
import { isDomainVerificationDisabled } from "@/lib/domain-verification";
import { isEmailDeliveryEnabled, sendOwnerCodeEmail } from "@/lib/email";
import { LIMITS, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

/** Human phrase for the confirmation email, keyed by the owner-only action. */
const ACTIONS: Record<string, string> = {
  billing: "manage billing for",
  retest: "retest",
};

/**
 * Second factor for owner-only actions: once the domain is verified, email a
 * 6-digit code to the verified address to prove control of the email (domain
 * verification alone is replayable — the token is derived from public inputs and
 * the DNS/well-known artifact stays published).
 */
export async function POST(req: NextRequest) {
  try {
    const { verificationId, action } = await req.json();
    if (typeof verificationId !== "string") {
      return NextResponse.json({ error: "Invalid request" }, { status: 400 });
    }

    // Test-stand bypass: skip the email second factor entirely.
    if (isDomainVerificationDisabled()) {
      return NextResponse.json({ required: false });
    }

    const verification = await getVerification(verificationId);
    if (!verification?.verified) {
      return NextResponse.json(
        { error: "Domain ownership verification required", code: "VERIFICATION_REQUIRED" },
        { status: 403 }
      );
    }

    if (!isEmailDeliveryEnabled()) {
      return NextResponse.json({ required: true, emailUnavailable: true });
    }

    const limited = await rateLimit(
      `owner-code:${verificationId}`,
      LIMITS.subscriptionCodeEmail.limit,
      LIMITS.subscriptionCodeEmail.windowMs
    );
    if (limited) return limited;

    const code = await issueSubscriptionCode(verificationId, verification.email, verification.target);
    const sent = await sendOwnerCodeEmail({
      email: verification.email,
      target: verification.target,
      action: ACTIONS[action as string] || "confirm an action for",
      code,
    });
    if (!sent) {
      return NextResponse.json(
        { error: "Could not send the confirmation code. Try again shortly." },
        { status: 502 }
      );
    }

    return NextResponse.json({ required: true, maskedEmail: maskEmail(verification.email) });
  } catch (error) {
    console.error("[ragnarok] Failed to start owner confirmation:", error);
    return NextResponse.json({ error: "Could not start confirmation" }, { status: 500 });
  }
}
