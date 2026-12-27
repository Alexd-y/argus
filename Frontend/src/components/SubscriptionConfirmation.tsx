"use client";

import { useState } from "react";
import Link from "next/link";
import type { ScanQuota } from "@/lib/scan-quota";
import type { ScanTier } from "@/lib/scan-tiers";
import { formatReportDayAndMonth } from "@/lib/report-date";
import { QuotaPips } from "@/components/scan/ScanQuota";
import { buttonClass } from "@/components/ui/Button";

interface SubscriptionConfirmationProps {
  verificationId: string;
  target: string;
  tier: ScanTier;
  tierName: string;
  planName: string;
  maskedEmail?: string;
  emailUnavailable?: boolean;
  starting: boolean;
  startError: string | null;
  onStart: (grant: string) => void;
  onBack: () => void;
}

interface Confirmed {
  grant: string;
  quota: ScanQuota;
  latestReportUrl: string | null;
}

type ResendState = "idle" | "sending" | "sent" | "failed";

export function SubscriptionConfirmation({
  verificationId,
  target,
  tier,
  tierName,
  planName,
  maskedEmail,
  emailUnavailable,
  starting,
  startError,
  onStart,
  onBack,
}: SubscriptionConfirmationProps) {
  const [code, setCode] = useState("");
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState<Confirmed | null>(null);
  const [resend, setResend] = useState<ResendState>("idle");

  const checkCode = async (value: string) => {
    setChecking(true);
    setError(null);
    try {
      const res = await fetch("/api/subscription-confirmation/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verificationId, code: value, tier }),
      });
      const data = await res.json();
      if (!res.ok || typeof data.grant !== "string") {
        setError(data.error || "Could not check the code");
        return;
      }
      setConfirmed({ grant: data.grant, quota: data.quota, latestReportUrl: data.latestReportUrl ?? null });
    } catch {
      setError("Could not check the code. Try again.");
    } finally {
      setChecking(false);
    }
  };

  const handleResend = async () => {
    setResend("sending");
    setError(null);
    setCode("");
    try {
      const res = await fetch("/api/subscription-confirmation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verificationId, tier }),
      });
      setResend(res.ok ? "sent" : "failed");
    } catch {
      setResend("failed");
    }
  };

  const quota = confirmed?.quota;
  const canStart = Boolean(quota?.canRetest);
  const atExtraCap = quota ? quota.remaining === 0 && quota.extra >= quota.extraCap : false;

  return (
    <div className="border border-[#A655F7]/40 bg-[#A655F7]/5 rounded p-4">
      <h3 className="text-[#E3CAFE] font-medium text-sm mb-2">Use your {planName} plan</h3>
      <p className="text-[11px] text-neutral-500 mb-3">
        Starting <span className="text-neutral-300">{tierName}</span> for{" "}
        <span className="text-neutral-300">{target}</span>
      </p>

      {emailUnavailable ? (
        <p className="text-xs text-neutral-400 mb-4 leading-relaxed">
          <span className="text-neutral-300">{target}</span> is already on your {planName} plan. We can&apos;t
          send a confirmation code right now, so start this scan with <span className="text-neutral-300">Retest</span>{" "}
          on your latest report. The link is in your report emails.
        </p>
      ) : !confirmed ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (code.length === 6) void checkCode(code);
          }}
        >
          <p className="text-xs text-neutral-400 mb-4 leading-relaxed">
            <span className="text-neutral-300">{target}</span> is already on your {planName} plan. To use one of
            its scans, enter the 6-digit code we sent to{" "}
            <span className="text-neutral-300">{maskedEmail}</span>.
          </p>

          <label htmlFor="subscription-code" className="block text-[10px] text-neutral-500 uppercase tracking-wider mb-1">
            Confirmation code
          </label>
          <input
            id="subscription-code"
            value={code}
            onChange={(e) => {
              const digits = e.target.value.replace(/\D/g, "").slice(0, 6);
              setCode(digits);
              setError(null);
              if (digits.length === 6 && !checking) void checkCode(digits);
            }}
            inputMode="numeric"
            autoComplete="one-time-code"
            autoFocus
            maxLength={6}
            placeholder="••••••"
            aria-invalid={Boolean(error)}
            aria-describedby="subscription-code-hint"
            className="w-full cursor-text bg-neutral-950 border border-neutral-700 focus:border-[#A655F7] px-3 py-2.5 text-center font-mono text-lg tracking-[0.5em] text-white placeholder:text-neutral-700 focus:outline-none rounded-sm"
          />
          <div id="subscription-code-hint" className="mt-2 mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
            <span className="text-neutral-500">The code expires in 10 minutes.</span>
            <button
              type="button"
              onClick={handleResend}
              disabled={resend === "sending"}
              className="cursor-pointer text-[#E3CAFE] underline underline-offset-2 hover:text-white disabled:cursor-default disabled:no-underline disabled:text-neutral-400"
            >
              {resend === "sending" ? "Sending..." : resend === "sent" ? "New code sent" : "Send a new code"}
            </button>
            {resend === "failed" && <span className="text-red-300">Could not send a new code.</span>}
          </div>

          {error && (
            <div role="alert" className="mb-3 border border-red-500/30 bg-red-500/5 rounded p-3 text-xs text-red-300">
              {error}
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-2">
            <button
              type="submit"
              disabled={code.length !== 6 || checking}
              className={buttonClass("primary", "md", "flex-1")}
            >
              {checking ? "Checking..." : "Confirm"}
            </button>
            <button type="button" onClick={onBack} className={buttonClass("secondary")}>
              Back
            </button>
          </div>
        </form>
      ) : null}

      {quota && (
        <>
          <div className="border border-neutral-800 bg-neutral-950 rounded-sm px-4 py-3.5 mb-4">
            <div className="text-[10px] uppercase tracking-wider text-neutral-500 mb-2">Scans this period</div>
            <p className="text-xs text-neutral-300 tabular-nums">
              <span className="text-white">{quota.remaining}</span> of {quota.capacity} remaining
            </p>
            <div className="mt-2.5">
              <QuotaPips quota={quota} />
            </div>
            <p className="text-[10px] text-neutral-500 mt-2.5">Resets {formatReportDayAndMonth(quota.periodEnd)}</p>
          </div>

          {canStart ? (
            <p className="text-xs text-neutral-400 mb-4 leading-relaxed">
              This scan uses 1 of them, leaving {quota.remaining - 1}. Nothing is charged, and the report opens fully
              unlocked.
            </p>
          ) : (
            <p className="text-xs text-amber-300 mb-4 leading-relaxed">
              {atExtraCap
                ? `No scans left, and the extra scan limit for this period is reached. Your scans reset ${formatReportDayAndMonth(quota.periodEnd)}.`
                : "No scans left this period. Buy an extra scan from your latest report, then come back to start it."}
            </p>
          )}

          {startError && (
            <div role="alert" className="mb-3 border border-red-500/30 bg-red-500/5 rounded p-3 text-xs text-red-300">
              {startError}
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-2">
            {canStart ? (
              <button
                type="button"
                onClick={() => onStart(confirmed!.grant)}
                disabled={starting}
                className={buttonClass("primary", "md", "flex-1")}
              >
                {starting ? "Starting..." : `Start ${tierName} scan`}
              </button>
            ) : !atExtraCap && confirmed?.latestReportUrl ? (
              <Link href={confirmed.latestReportUrl} className={buttonClass("primary", "md", "flex-1")}>
                Open latest report
              </Link>
            ) : null}
            <button type="button" onClick={onBack} className={buttonClass("secondary")}>
              Back
            </button>
          </div>
        </>
      )}

      {emailUnavailable && (
        <button type="button" onClick={onBack} className={buttonClass("secondary")}>
          Back
        </button>
      )}
    </div>
  );
}
