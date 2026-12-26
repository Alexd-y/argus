import { NextRequest, NextResponse } from "next/server";
import { createScan, getStoredScan, toScanResponse } from "@/lib/scans";
import type { ScanTier } from "@/lib/scan-tiers";
import { includesDarkWebMonitoring, isPaidTier } from "@/lib/scan-tiers";
import { isValidEmail, validateTarget } from "@/lib/validation";
import { isDomainVerificationDisabled, normalizeHostname } from "@/lib/domain-verification";
import {
  expectedVerificationToken,
  hasOwnershipProof,
  isVerificationValid,
  issueVerificationChallenge,
} from "@/lib/verification-store";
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

      // Authorization: a retest spends a scan credit, so require the same domain
      // ownership proof as a new paid scan (or the test-stand bypass). Without
      // this, anyone with the shareable scan link + its email could drain the
      // owner's retest credits.
      if (!(await hasOwnershipProof(verificationId, parent.target, parent.email))) {
        const challenge = await issueVerificationChallenge(parent.target, parent.email);
        return NextResponse.json(
          {
            error: "Verify domain ownership to retest this target",
            code: "VERIFICATION_REQUIRED",
            verificationId: challenge.id,
            recordHost: challenge.recordHost,
            recordValue: challenge.token,
            target: challenge.target,
          },
          { status: 403 }
        );
      }

      // Second factor: an emailed owner code proves control of the email, since
      // domain proof alone is replayable. Without it, anyone who can re-mint a
      // verified record (while the DNS artifact is up) could drain credits.
      // Skipped only under the test-stand bypass.
      if (!isDomainVerificationDisabled()) {
        const confirmed =
          typeof subscriptionGrant === "string" &&
          (await redeemSubscriptionGrant(verificationId as string, subscriptionGrant, parent.email, parent.target));
        if (!confirmed) {
          return NextResponse.json(
            { error: "Confirm the code we emailed you to retest this target", code: "OWNER_CONFIRMATION_REQUIRED" },
            { status: 403 }
          );
        }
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

    const verificationDisabled = isDomainVerificationDisabled();
    const sessionOk =
      typeof verificationId === "string" &&
      (await isVerificationValid(verificationId, trimmedTarget, trimmedEmail));
    const published =
      sessionOk || verificationDisabled
        ? { verified: true }
        : await verifyOwnershipToken(trimmedTarget, expectedVerificationToken(trimmedTarget, trimmedEmail));

    if (!verificationDisabled && !sessionOk && !published.verified) {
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
