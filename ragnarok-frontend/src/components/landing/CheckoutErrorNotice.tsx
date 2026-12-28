"use client";

import { useSearchParams } from "next/navigation";
import { SUPPORT_EMAIL, SUPPORT_URL } from "@/lib/landing-content";

/** Codes sent by `/api/checkout/complete` when it cannot route the buyer back to their report. */
const MESSAGES: Record<string, string> = {
  missing_session: "We couldn't read your checkout session.",
  invalid_session: "That checkout session isn't linked to a scan.",
  scan_not_found: "We couldn't find the scan this checkout was for.",
  checkout_failed: "We couldn't confirm your payment when you returned from Stripe.",
};

export function CheckoutErrorNotice() {
  const code = useSearchParams().get("error");
  const message = code ? MESSAGES[code] : undefined;
  if (!message) return null;

  return (
    <div
      role="alert"
      className="mt-16 sm:mt-20 border border-amber-500/30 bg-amber-500/5 rounded-sm p-4 text-xs text-amber-200 leading-relaxed"
    >
      <p className="text-sm text-amber-100 mb-1">{message}</p>
      <p>
        If you completed payment, don&apos;t pay again: your report unlocks automatically within a few minutes. Open
        it from your scan email or the scan page you started from. If it stays locked, email{" "}
        <a href={SUPPORT_URL} className="underline underline-offset-2 hover:text-white">
          {SUPPORT_EMAIL}
        </a>{" "}
        with the address you scanned.
      </p>
    </div>
  );
}
