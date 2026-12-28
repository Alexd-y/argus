import { NextRequest, NextResponse } from "next/server";
import Stripe from "stripe";
import { addBonusCredits, resetPeriodBySubscriptionId, setSubscriptionStatus } from "@/lib/entitlements";
import type { SubscriptionStatus } from "@/lib/scan-quota";
import { getStripe } from "@/lib/stripe";
import { billingRefsFromSession, isCheckoutSettled, subscriptionIdFromInvoice } from "@/lib/stripe-refs";
import { getStoredScan, markScanPaid } from "@/lib/scans";

export const runtime = "nodejs";

function statusFromStripe(status: Stripe.Subscription.Status): SubscriptionStatus {
  if (status === "active" || status === "trialing") return "active";
  if (status === "canceled" || status === "incomplete_expired") return "canceled";
  return "past_due";
}

export async function POST(req: NextRequest) {
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!webhookSecret) {
    console.error("STRIPE_WEBHOOK_SECRET is not configured");
    return NextResponse.json({ error: "Webhook not configured" }, { status: 500 });
  }

  const body = await req.text();
  const signature = req.headers.get("stripe-signature");

  if (!signature) {
    return NextResponse.json({ error: "Missing signature" }, { status: 400 });
  }

  let event: Stripe.Event;
  try {
    event = getStripe().webhooks.constructEvent(body, signature, webhookSecret);
  } catch (err) {
    console.error("Webhook signature verification failed:", err);
    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  }

  try {
    switch (event.type) {
      case "checkout.session.completed": {
        const session = event.data.object;
        const scanId = session.metadata?.scanId;
        if (!scanId || !isCheckoutSettled(session)) break;
        if (session.metadata?.kind === "extra_scan") {
          const scan = await getStoredScan(scanId);
          if (scan) await addBonusCredits(scan, 1, session.id);
        } else {
          await markScanPaid(scanId, billingRefsFromSession(session));
        }
        break;
      }
      case "invoice.paid": {
        const invoice = event.data.object;
        const subscriptionId = subscriptionIdFromInvoice(invoice);
        if (subscriptionId && invoice.billing_reason === "subscription_cycle") {
          await resetPeriodBySubscriptionId(subscriptionId);
        } else if (subscriptionId) {
          await setSubscriptionStatus(subscriptionId, "active");
        }
        break;
      }
      case "invoice.payment_failed": {
        const subscriptionId = subscriptionIdFromInvoice(event.data.object);
        if (subscriptionId) await setSubscriptionStatus(subscriptionId, "past_due");
        break;
      }
      case "customer.subscription.updated": {
        const subscription = event.data.object;
        await setSubscriptionStatus(subscription.id, statusFromStripe(subscription.status));
        break;
      }
      case "customer.subscription.deleted": {
        await setSubscriptionStatus(event.data.object.id, "canceled");
        break;
      }
    }
  } catch (error) {
    console.error(`[ragnarok] Webhook ${event.type} failed:`, error);
    return NextResponse.json({ error: "Webhook handler failed" }, { status: 500 });
  }

  return NextResponse.json({ received: true });
}
