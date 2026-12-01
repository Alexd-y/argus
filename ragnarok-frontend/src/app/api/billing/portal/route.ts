import { NextRequest, NextResponse } from "next/server";
import { getEntitlement } from "@/lib/entitlements";
import { getStoredScan } from "@/lib/scans";
import { getBaseUrl, getStripe } from "@/lib/stripe";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  try {
    const { scanId } = (await req.json()) as { scanId?: unknown };
    if (!scanId || typeof scanId !== "string") {
      return NextResponse.json({ error: "Scan ID is required" }, { status: 400 });
    }

    const limited = await rateLimit(`portal:ip:${clientIp(req)}`, 20, 60 * 60 * 1000);
    if (limited) return limited;

    const scan = await getStoredScan(scanId);
    if (!scan || !scan.paid || scan.tier === "free") {
      return NextResponse.json({ error: "No subscription found for this report" }, { status: 404 });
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
