"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import type { ScanData } from "@/lib/scan-types";
import { quotaSlots, type ScanQuota } from "@/lib/scan-quota";
import { getExtraScanCtaLabel } from "@/lib/scan-tiers";
import { formatReportDayAndMonth } from "@/lib/report-date";
import { DomainVerification } from "@/components/DomainVerification";
import { OwnerCodeConfirmation } from "@/components/scan/OwnerCodeConfirmation";
import { useOwnershipGate, type OwnershipProof } from "@/components/scan/useOwnershipGate";

interface ScanQuotaSectionProps {
  scan: ScanData;
  sample?: boolean;
  /** Drives the simulated retest on the sample report instead of creating a real scan. */
  onSampleRetest?: () => void;
  sampleRetesting?: boolean;
}

export function QuotaPips({ quota }: { quota: ScanQuota }) {
  return (
    <div className="flex gap-1">
      {quotaSlots(quota).map((slot) => {
        const tone = slot.used
          ? "bg-neutral-800 border-neutral-700"
          : slot.extra
            ? "border-[#A655F7]/50 bg-[#A655F7]/20"
            : "border-emerald-500/50 bg-emerald-500/20";
        return (
          <span
            key={slot.index}
            className={`h-1.5 w-full max-w-6 border rounded-sm ${tone}`}
            title={`Scan ${slot.index + 1}: ${slot.used ? "used" : slot.extra ? "extra" : "ready"}`}
          />
        );
      })}
    </div>
  );
}

export function ScanQuotaTile({
  scan,
  sample = false,
  onSampleRetest,
  sampleRetesting = false,
}: ScanQuotaSectionProps) {
  const router = useRouter();
  const quota = scan.quota;
  const [retesting, setRetesting] = useState(false);
  const [buying, setBuying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [openingPortal, setOpeningPortal] = useState(false);
  const gate = useOwnershipGate(scan.target, scan.email);

  if (!quota) return null;

  const active = quota.subscriptionStatus === "active";

  const remaining = quotaExceeded ? 0 : quota.remaining;
  const used = quotaExceeded ? quota.capacity : quota.used;
  const extraAtCap = quota.extra >= quota.extraCap;
  const displayQuota: ScanQuota = {
    ...quota,
    remaining,
    used,
    canRetest: active && remaining > 0,
    canBuyExtra: active && remaining === 0 && !extraAtCap,
  };
  const canRetest = (sample ? Boolean(onSampleRetest) : true) && active && remaining > 0;
  const canBuyExtra = !sample && displayQuota.canBuyExtra;
  const atExtraCap = !sample && active && remaining === 0 && extraAtCap;
  const canManageBilling = !sample && quota.canManageBilling;
  const retestPending = sample ? sampleRetesting : retesting;

  const doRetest = async ({ verificationId, subscriptionGrant }: OwnershipProof) => {
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: scan.target,
        email: scan.email,
        tier: scan.tier,
        parentScanId: scan.id,
        darkWebMonitoring: scan.darkWebMonitoring,
        retest: true,
        verificationId,
        subscriptionGrant,
      }),
    });
    const data = await res.json();
    if (data.code === "SUBSCRIPTION_INACTIVE") {
      setError(data.error || "Your subscription is not active. Update billing to retest.");
      return;
    }
    if (data.code === "QUOTA_EXCEEDED") {
      setQuotaExceeded(true);
      setError(
        extraAtCap
          ? `No scans remaining. Extra scan limit reached (${quota.extraCap} additional this period).`
          : "No scans remaining this period. Buy an extra scan to retest."
      );
      return;
    }
    if (!res.ok) {
      setError(data.error || "Could not start retest");
      return;
    }
    if (typeof data.url === "string") router.push(data.url);
  };

  const handleRetest = async () => {
    setRetesting(true);
    setError(null);
    try {
      // Two-factor: prove domain + email ownership (server enforces both), then retest.
      await gate.run(doRetest, "retest");
    } finally {
      setRetesting(false);
    }
  };

  const handleBuyExtra = async () => {
    setBuying(true);
    setError(null);
    try {
      const res = await fetch("/api/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scanId: scan.id, kind: "extra_scan" }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Checkout failed");
        return;
      }
      if (data.url) router.push(data.url);
    } catch {
      setError("Could not reach payment service. Try again.");
    } finally {
      setBuying(false);
    }
  };

  const doManageBilling = async ({ verificationId, subscriptionGrant }: OwnershipProof) => {
    const res = await fetch("/api/billing/portal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scanId: scan.id, verificationId, subscriptionGrant }),
    });
    const data = await res.json();
    if (!res.ok || typeof data.url !== "string") {
      setError(data.error || "Could not open billing settings");
      return;
    }
    window.location.assign(data.url);
  };

  const handleManageBilling = async () => {
    setOpeningPortal(true);
    setError(null);
    try {
      // Two-factor: prove domain + email ownership (server enforces both), then open billing.
      await gate.run(doManageBilling, "billing");
    } finally {
      setOpeningPortal(false);
    }
  };

  return (
    <div className="bg-neutral-900 px-4 py-3.5">
      <div className="text-[10px] uppercase tracking-wider text-neutral-500 mb-2">Scans this period</div>

      <div className="flex items-baseline justify-between gap-3">
        <p className="text-xs text-neutral-300 tabular-nums">
          <span className="text-white">{remaining}</span> of {displayQuota.capacity} remaining
        </p>
        {canRetest ? (
          <button
            type="button"
            onClick={sample ? onSampleRetest : handleRetest}
            disabled={retestPending || gate.busy}
            className="flex-shrink-0 cursor-pointer bg-brand-fill px-2.5 py-1 text-white text-[11px] font-medium hover:bg-brand-fill-hover rounded-sm disabled:opacity-60"
          >
            {retestPending ? (sample ? "Retesting..." : "Starting...") : "Retest"}
          </button>
        ) : canBuyExtra ? (
          <button
            type="button"
            onClick={handleBuyExtra}
            disabled={buying}
            className="flex-shrink-0 cursor-pointer bg-brand-fill px-2.5 py-1 text-white text-[11px] font-medium hover:bg-brand-fill-hover rounded-sm disabled:opacity-60"
          >
            {buying ? "Redirecting..." : getExtraScanCtaLabel(scan.tier, quota.extra)}
          </button>
        ) : null}
      </div>

      <div className="mt-2.5">
        <QuotaPips quota={displayQuota} />
      </div>

      <p className="text-[10px] text-neutral-500 mt-2.5">
        {atExtraCap
          ? `Additional limit reached (${quota.extraCap} of ${quota.extraCap})`
          : quota.extra > 0
            ? `${quota.extra} of ${quota.extraCap} additional bought`
            : `Up to ${quota.extraCap} additional`}
        {` · resets ${formatReportDayAndMonth(quota.periodEnd)}`}
      </p>
      {!active ? (
        <p className="text-[11px] text-amber-400 mt-2">
          {quota.subscriptionStatus === "canceled"
            ? "Subscription canceled. This report stays available; retests are paused."
            : "Payment issue on your subscription. Retests are paused until billing is updated."}
        </p>
      ) : null}
      {canManageBilling ? (
        <button
          type="button"
          onClick={handleManageBilling}
          disabled={openingPortal || gate.busy}
          className="mt-2 cursor-pointer text-[11px] text-brand-text hover:text-[#b875f8] underline disabled:opacity-60"
        >
          {openingPortal ? "Opening billing..." : "Manage billing"}
        </button>
      ) : null}
      {error ? <p className="text-[11px] text-red-400 mt-2">{error}</p> : null}
      {gate.error ? <p className="text-[11px] text-red-400 mt-2">{gate.error}</p> : null}
      {gate.domainChallenge ? (
        <div className="mt-3">
          <DomainVerification
            target={gate.domainChallenge.target}
            email={scan.email}
            recordHost={gate.domainChallenge.recordHost}
            recordValue={gate.domainChallenge.recordValue}
            verificationId={gate.domainChallenge.verificationId}
            emailEnabled={scan.emailNotifications}
            onVerified={gate.onDomainVerified}
            onCancel={gate.clear}
          />
        </div>
      ) : null}
      {gate.codeChallenge ? (
        <div className="mt-3">
          <OwnerCodeConfirmation
            verificationId={gate.codeChallenge.verificationId}
            action={gate.codeChallenge.action}
            target={scan.target}
            maskedEmail={gate.codeChallenge.maskedEmail}
            emailUnavailable={gate.codeChallenge.emailUnavailable}
            onConfirmed={gate.onCodeConfirmed}
            onCancel={gate.clear}
          />
        </div>
      ) : null}
    </div>
  );
}
