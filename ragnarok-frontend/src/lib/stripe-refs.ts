import type Stripe from "stripe";
import type { BillingRefs } from "./entitlements";

function idOf(value: string | { id: string } | null | undefined): string | null {
  if (!value) return null;
  return typeof value === "string" ? value : value.id;
}

export function billingRefsFromSession(session: Stripe.Checkout.Session): BillingRefs {
  return {
    stripeSubscriptionId: idOf(session.subscription),
    stripeCustomerId: idOf(session.customer),
  };
}

/** A fully discounted checkout completes with `no_payment_required` and must unlock like a paid one. */
export function isCheckoutSettled(session: Stripe.Checkout.Session): boolean {
  return session.payment_status === "paid" || session.payment_status === "no_payment_required";
}

export function subscriptionIdFromInvoice(invoice: Stripe.Invoice): string | null {
  return idOf(invoice.parent?.subscription_details?.subscription);
}
