import { NextRequest, NextResponse } from "next/server";
import { getEntitlement } from "@/lib/entitlements";
import { getStoredScan } from "@/lib/scans";
import { getBaseUrl, getStripe } from "@/lib/stripe";
import { clientIp, rateLimit } from "@/lib/rate-limit";
import { hasOwnershipProof, issueVerificationChallenge } from "@/lib/verification-store";
import { isDomainVerificationDisabled } from "@/lib/domain-verification";
import { redeemSubscriptionGrant } from "@/lib/subscription-confirmation";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  try {
    const { scanId, verificationId, subscriptionGrant } = (await req.json()) as {
      scanId?: unknown;
      verificationId?: unknown;
      subscriptionGrant?: unknown;
    };
    if (!scanId || typeof scanId !== "string") {
      return NextResponse.json({ error: "Scan ID is required" }, { status: 400 });
    }

    const limited = await rateLimit(`portal:ip:${clientIp(req)}`, 20, 60 * 60 * 1000);
    if (limited) return limited;

    const scan = await getStoredScan(scanId);
    if (!scan || !scan.paid || scan.tier === "free") {
      return NextResponse.json({ error: "No subscription found for this report" }, { status: 404 });
    }

    // Authorization: opening the Stripe billing portal exposes and lets the caller
    // manage the customer's subscription. Knowing the scan id is not enough (it
    // travels in the shareable report link) — require proof of ownership of the
    // subscription's domain, or the test-stand bypass. Prevents the billing IDOR.
    if (!(await hasOwnershipProof(verificationId, scan.target, scan.email))) {
      const challenge = await issueVerificationChallenge(scan.target, scan.email);
      return NextResponse.json(
        {
          error: "Verify domain ownership to manage billing",
          code: "VERIFICATION_REQUIRED",
          verificationId: challenge.id,
          recordHost: challenge.recordHost,
          recordValue: challenge.token,
          target: challenge.target,
        },
        { status: 403 }
      );
    }

    // Second factor: an emailed owner code proves control of the email. Domain
    // proof alone is replayable (public-derived token + persistent DNS artifact),
    // so a verified id is not enough to open the customer's billing portal.
    // Skipped only under the test-stand bypass.
    if (!isDomainVerificationDisabled()) {
      const confirmed =
        typeof subscriptionGrant === "string" &&
        (await redeemSubscriptionGrant(verificationId as string, subscriptionGrant, scan.email, scan.target));
      if (!confirmed) {
        return NextResponse.json(
          { error: "Confirm the code we emailed you to manage billing", code: "OWNER_CONFIRMATION_REQUIRED" },
          { status: 403 }
        );
      }
    }

    const entitlement = await getEntitlement(scan.email, scan.target);
    if (!entitlement?.stripeCustomerId) {
      return NextResponse.json({ error: "No billing account found for this report" }, { status: 404 });
    }

    const session = await getStripe().billingPortal.sessions.create({
      customer: entitlement.stripeCustomerId,
      return_url: `${getBaseUrl()}/scan/${scan.id}`,
    });
    return NextResponse.json({ url: session.url });
  } catch (error) {
    console.error("[ragnarok] Billing portal error:", error);
    return NextResponse.json({ error: "Could not open billing settings" }, { status: 500 });
  }
}
