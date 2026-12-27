import { NextRequest, NextResponse } from "next/server";
import { createScan, getStoredScan, toScanResponse } from "@/lib/scans";
import type { ScanTier } from "@/lib/scan-tiers";
import { includesDarkWebMonitoring, isPaidTier } from "@/lib/scan-tiers";
import { isValidEmail, validateTarget } from "@/lib/validation";
import {
  isBackendProxyEnabled,
  proxyCreateScan,
  type BackendProxyError,
} from "@/lib/backendClient";
import { normalizeHostname } from "@/lib/domain-verification";
import { expectedVerificationToken, isVerificationValid } from "@/lib/verification-store";
import { verifyOwnershipToken } from "@/lib/verify-ownership";
import { consumeCredit, getScanQuota } from "@/lib/entitlements";
import { LIMITS, clientIp, rateLimit } from "@/lib/rate-limit";
import { findCoveringSubscription, redeemSubscriptionGrant } from "@/lib/subscription-confirmation";

export const runtime = "nodejs";

const VALID_TIERS: ScanTier[] = ["free", "standard", "premium"];

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { target, email, tier, parentScanId, verificationId, darkWebMonitoring, retest, subscriptionGrant } = body;

    if (!target || typeof target !== "string") {
      return NextResponse.json({ error: "Target is required" }, { status: 400 });
    }

    if (!email || typeof email !== "string" || !isValidEmail(email)) {
      return NextResponse.json({ error: "Valid email is required" }, { status: 400 });
    }

    if (!tier || !VALID_TIERS.includes(tier)) {
      return NextResponse.json({ error: "Invalid tier" }, { status: 400 });
    }

    const targetCheck = validateTarget(target.trim());
    if (!targetCheck.valid) {
      return NextResponse.json({ error: targetCheck.message || "Enter a valid domain or URL" }, { status: 400 });
    }

    const trimmedEmail = email.trim();
    const trimmedTarget = normalizeHostname(target.trim());

    if (!trimmedTarget) {
      return NextResponse.json({ error: "Target is required" }, { status: 400 });
    }

    const ipLimited = await rateLimit(`scan:ip:${clientIp(req)}`, LIMITS.scanPerIp.limit, LIMITS.scanPerIp.windowMs);
    if (ipLimited) return ipLimited;

    // Opt-in real backend path (ARGUS_USE_BACKEND). Forwards to backend
    // POST /api/v1/scans with the canonical scan_profile; no mock scanner.
    // Verification/quota/subscription/retest remain demo-only features
    // handled below on the non-proxy path.
    if (!retest && isBackendProxyEnabled()) {
      try {
        const created = await proxyCreateScan({
          target: trimmedTarget,
          email: trimmedEmail,
          tier,
          engagementId: typeof body.engagement_id === "string" ? body.engagement_id : undefined,
          labLeaseId: typeof body.lab_lease_id === "string" ? body.lab_lease_id : undefined,
          correlationId: req.headers.get("x-correlation-id") ?? undefined,
        });
        return NextResponse.json({
          id: created.scan_id,
          url: `/scan/${created.scan_id}`,
          scan: { id: created.scan_id, status: created.status, target: trimmedTarget, tier },
        });
      } catch (e) {
        const err = e as BackendProxyError;
        return NextResponse.json(
          { error: err.error, code: err.code, details: err.details },
          { status: err.status || 502 }
        );
      }
    }

    const parent =
      typeof parentScanId === "string" && parentScanId ? await getStoredScan(parentScanId) : null;

    if (retest) {
      if (!parent) {
        return NextResponse.json({ error: "Original scan not found" }, { status: 404 });
      }
      if (
        parent.target !== trimmedTarget ||
        parent.email.trim().toLowerCase() !== trimmedEmail.toLowerCase()
      ) {
        return NextResponse.json({ error: "Retest must use the same target and email" }, { status: 400 });
      }
      if (!parent.paid || !isPaidTier(parent.tier)) {
        return NextResponse.json({ error: "Subscribe to retest this target" }, { status: 403 });
      }

      const consumed = await consumeCredit(parent);
      if (!consumed.ok) {
        const inactive = consumed.reason === "subscription_inactive";
        return NextResponse.json(
          {
            error: inactive
              ? "Your subscription is not active. Update billing to retest."
              : "No scans remaining this month",
            code: inactive ? "SUBSCRIPTION_INACTIVE" : "QUOTA_EXCEEDED",
            quota: await getScanQuota(parent),
          },
          { status: 402 }
        );
      }

      const scan = await createScan({
        target: trimmedTarget,
        email: trimmedEmail,
        tier: parent.tier,
        parentScanId: parent.id,
        darkWebMonitoring: parent.darkWebMonitoring,
        paid: true,
        quotaCharged: true,
        quotaSource: consumed.source,
      });

      return NextResponse.json({
        id: scan.id,
        url: `/scan/${scan.id}`,
        scan: await toScanResponse(scan),
      });
    }

    const sessionOk =
      typeof verificationId === "string" &&
      (await isVerificationValid(verificationId, trimmedTarget, trimmedEmail));
    const published = sessionOk
      ? { verified: true }
      : await verifyOwnershipToken(trimmedTarget, expectedVerificationToken(trimmedTarget, trimmedEmail));

    if (!sessionOk && !published.verified) {
      return NextResponse.json(
        { error: "Domain ownership verification required", code: "VERIFICATION_REQUIRED" },
        { status: 403 }
      );
    }

    const targetLimited = await rateLimit(
      `scan:target:${trimmedTarget}`,
      LIMITS.scanPerTarget.limit,
      LIMITS.scanPerTarget.windowMs
    );
    if (targetLimited) return targetLimited;

    const subscription = await findCoveringSubscription(trimmedEmail, trimmedTarget, tier);
    if (subscription) {
      const confirmed =
        typeof verificationId === "string" &&
        typeof subscriptionGrant === "string" &&
        (await redeemSubscriptionGrant(verificationId, subscriptionGrant, trimmedEmail, trimmedTarget));
      if (!confirmed) {
        return NextResponse.json(
          {
            error: "This domain is already on your plan. Confirm with the code we email you to use one of its scans.",
            code: "SUBSCRIPTION_CONFIRMATION_REQUIRED",
          },
          { status: 409 }
        );
      }

      const consumed = await consumeCredit({ email: trimmedEmail, target: trimmedTarget, tier });
      if (!consumed.ok) {
        const inactive = consumed.reason === "subscription_inactive";
        return NextResponse.json(
          {
            error: inactive
              ? "Your subscription is not active. Update billing to scan again."
              : "No scans remaining this month",
            code: inactive ? "SUBSCRIPTION_INACTIVE" : "QUOTA_EXCEEDED",
          },
          { status: 402 }
        );
      }

      const scan = await createScan({
        target: trimmedTarget,
        email: trimmedEmail,
        tier,
        parentScanId: parent?.target === trimmedTarget ? parent.id : undefined,
        darkWebMonitoring: includesDarkWebMonitoring(tier, darkWebMonitoring),
        paid: true,
        quotaCharged: true,
        quotaSource: consumed.source,
      });

      return NextResponse.json({
        id: scan.id,
        url: `/scan/${scan.id}`,
        scan: await toScanResponse(scan),
      });
    }

    const scan = await createScan({
      target: trimmedTarget,
      email: trimmedEmail,
      tier,
      parentScanId: parent?.target === trimmedTarget ? parent.id : undefined,
      darkWebMonitoring: includesDarkWebMonitoring(tier, darkWebMonitoring),
    });

    return NextResponse.json({
      id: scan.id,
      url: `/scan/${scan.id}`,
      scan: await toScanResponse(scan),
    });
  } catch (error) {
    console.error("[ragnarok] Failed to create scan:", error);
    return NextResponse.json({ error: "Failed to create scan" }, { status: 500 });
  }
}
