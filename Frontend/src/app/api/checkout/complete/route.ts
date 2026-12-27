import { NextRequest, NextResponse } from "next/server";
import { addBonusCredits } from "@/lib/entitlements";
import { getStoredScan, markScanPaid, isScanUnlocked } from "@/lib/scans";
import { getStripe, getBaseUrl } from "@/lib/stripe";
import { billingRefsFromSession, isCheckoutSettled } from "@/lib/stripe-refs";

export const runtime = "nodejs";

export async function GET(req: NextRequest) {
  const sessionId = req.nextUrl.searchParams.get("session_id");
  const baseUrl = getBaseUrl();

  if (!sessionId) {
    return NextResponse.redirect(`${baseUrl}/?error=missing_session`);
  }

  try {
    const session = await getStripe().checkout.sessions.retrieve(sessionId);
    const scanId = session.metadata?.scanId;
    const kind = session.metadata?.kind;

    if (!scanId) {
      return NextResponse.redirect(`${baseUrl}/?error=invalid_session`);
    }

    const scan = await getStoredScan(scanId);
    if (!scan) {
      return NextResponse.redirect(`${baseUrl}/?error=scan_not_found`);
    }

    const paid = isCheckoutSettled(session);

    if (kind === "extra_scan") {
      if (paid) {
        await addBonusCredits(scan, 1, sessionId);
      }
      return NextResponse.redirect(`${baseUrl}/scan/${scanId}${paid ? "?credits=1" : "?pending=true"}`);
    }

    const updated = paid ? await markScanPaid(scanId, billingRefsFromSession(session)) : scan;
    const unlocked = updated ? isScanUnlocked(updated) && updated.tier !== "free" : false;
    const query = unlocked ? "?unlocked=true" : "?pending=true";

    return NextResponse.redirect(`${baseUrl}/scan/${scanId}${query}`);
  } catch (error) {
    console.error("Checkout complete error:", error);
    return NextResponse.redirect(`${baseUrl}/?error=checkout_failed`);
  }
}
