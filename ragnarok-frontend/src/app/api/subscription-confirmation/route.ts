import { NextRequest, NextResponse } from "next/server";
import { getVerification } from "@/lib/verification-store";
import { getTierConfig, type ScanTier } from "@/lib/scan-tiers";
import { findCoveringSubscription, issueSubscriptionCode, maskEmail } from "@/lib/subscription-confirmation";
import { isEmailDeliveryEnabled, sendSubscriptionCodeEmail } from "@/lib/email";
import { LIMITS, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

const VALID_TIERS: ScanTier[] = ["free", "standard", "premium"];

/** Tells the start form whether this verified email already has a plan for the domain, and emails a code if so. */
export async function POST(req: NextRequest) {
  try {
    const { verificationId, tier } = await req.json();
    if (typeof verificationId !== "string" || !VALID_TIERS.includes(tier)) {
      return NextResponse.json({ error: "Invalid request" }, { status: 400 });
    }

    const verification = await getVerification(verificationId);
    if (!verification?.verified) {
      return NextResponse.json(
        { error: "Domain ownership verification required", code: "VERIFICATION_REQUIRED" },
        { status: 403 }
      );
    }

    const entitlement = await findCoveringSubscription(verification.email, verification.target, tier);
    if (!entitlement) return NextResponse.json({ required: false });

    const planName = getTierConfig(entitlement.tier).name;
    if (!isEmailDeliveryEnabled()) {
      return NextResponse.json({ required: true, planName, emailUnavailable: true });
    }

    const limited = await rateLimit(
      `subscription-code:${verificationId}`,
      LIMITS.subscriptionCodeEmail.limit,
      LIMITS.subscriptionCodeEmail.windowMs
    );
    if (limited) return limited;

    const code = await issueSubscriptionCode(verificationId, verification.email, verification.target);
    const sent = await sendSubscriptionCodeEmail({
      email: verification.email,
      target: verification.target,
      planName,
      code,
    });
    if (!sent) {
      return NextResponse.json({ error: "Could not send the confirmation code. Try again shortly." }, { status: 502 });
    }

    return NextResponse.json({ required: true, planName, maskedEmail: maskEmail(verification.email) });
  } catch (error) {
    console.error("[ragnarok] Failed to start subscription confirmation:", error);
    return NextResponse.json({ error: "Could not check your subscription" }, { status: 500 });
  }
}
