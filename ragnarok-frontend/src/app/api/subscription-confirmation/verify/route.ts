import { NextRequest, NextResponse } from "next/server";
import { getVerification } from "@/lib/verification-store";
import { getTierConfig, type ScanTier } from "@/lib/scan-tiers";
import { confirmSubscriptionCode, latestPaidScanId } from "@/lib/subscription-confirmation";
import { LIMITS, clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

const VALID_TIERS: ScanTier[] = ["free", "standard", "premium"];

const FAILURE_MESSAGES = {
  invalid: "That code doesn't match. Check the latest email and try again.",
  expired: "This code has expired. Send a new one.",
  too_many_attempts: "Too many incorrect codes. Send a new one.",
  no_subscription: "This plan is no longer active for this domain. Go back and start the scan again.",
} as const;

/** Checks the emailed code and returns the subscriber's scan count plus a single-use grant for /api/scans. */
export async function POST(req: NextRequest) {
  try {
    const { verificationId, code, tier } = await req.json();
    if (typeof verificationId !== "string" || typeof code !== "string" || !VALID_TIERS.includes(tier)) {
      return NextResponse.json({ error: "Invalid request" }, { status: 400 });
    }

    const limited = await rateLimit(
      `subscription-code-check:${clientIp(req)}`,
      LIMITS.subscriptionCodeCheckPerIp.limit,
      LIMITS.subscriptionCodeCheckPerIp.windowMs
    );
    if (limited) return limited;

    const result = await confirmSubscriptionCode(verificationId, code.trim(), tier);
    if (!result.ok) {
      return NextResponse.json({ error: FAILURE_MESSAGES[result.reason], code: result.reason }, { status: 400 });
    }

    let latestReportUrl: string | null = null;
    if (!result.quota.canRetest) {
      const verification = await getVerification(verificationId);
      const latestId = verification ? await latestPaidScanId(verification.email, verification.target) : null;
      latestReportUrl = latestId ? `/scan/${latestId}` : null;
    }

    return NextResponse.json({
      grant: result.grant,
      planName: getTierConfig(result.tier).name,
      quota: result.quota,
      latestReportUrl,
    });
  } catch (error) {
    console.error("[ragnarok] Failed to confirm subscription code:", error);
    return NextResponse.json({ error: "Could not check the code" }, { status: 500 });
  }
}
