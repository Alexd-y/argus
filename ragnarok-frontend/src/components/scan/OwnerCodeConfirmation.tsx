"use client";

import { useState } from "react";
import { buttonClass } from "@/components/ui/Button";

type ResendState = "idle" | "sending" | "sent" | "failed";

interface OwnerCodeConfirmationProps {
  verificationId: string;
  action: "billing" | "retest";
  target: string;
  maskedEmail?: string;
  emailUnavailable?: boolean;
  onConfirmed: (grant: string) => void;
  onCancel: () => void;
}

/**
 * Second-factor code entry for owner-only actions (billing portal, retest).
 * Submits the emailed 6-digit code to /api/owner-confirmation/verify and hands
 * the single-use grant back to the caller. Generic — no scan-spend semantics.
 */
export function OwnerCodeConfirmation({
  verificationId,
  action,
  target,
  maskedEmail,
  emailUnavailable,
  onConfirmed,
  onCancel,
}: OwnerCodeConfirmationProps) {
  const [code, setCode] = useState("");
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resend, setResend] = useState<ResendState>("idle");

  const title = action === "billing" ? "Confirm it's you to manage billing" : "Confirm it's you to retest";

  const checkCode = async (value: string) => {
    setChecking(true);
    setError(null);
    try {
      const res = await fetch("/api/owner-confirmation/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verificationId, code: value }),
      });
      const data = await res.json();
      if (!res.ok || typeof data.grant !== "string") {
        setError(data.error || "Could not check the code");
        return;
      }
      onConfirmed(data.grant);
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
      const res = await fetch("/api/owner-confirmation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verificationId, action }),
      });
      setResend(res.ok ? "sent" : "failed");
    } catch {
      setResend("failed");
    }
  };

  return (
    <div className="border border-[#A655F7]/40 bg-[#A655F7]/5 rounded p-4 text-left">
      <h3 className="text-[#E3CAFE] font-medium text-sm mb-2">{title}</h3>
      {emailUnavailable ? (
        <>
          <p className="text-xs text-neutral-400 mb-4 leading-relaxed">
            We can&apos;t send a confirmation code right now (email delivery isn&apos;t configured). This action
            needs a one-time code sent to the owner of <span className="text-neutral-300">{target}</span>.
          </p>
          <button type="button" onClick={onCancel} className={buttonClass("secondary")}>
            Back
          </button>
        </>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (code.length === 6) void checkCode(code);
          }}
        >
          <p className="text-xs text-neutral-400 mb-4 leading-relaxed">
            Enter the 6-digit code we sent to <span className="text-neutral-300">{maskedEmail}</span> to confirm you
            own <span className="text-neutral-300">{target}</span>.
          </p>
          <input
            id="owner-code"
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
            className="w-full cursor-text bg-neutral-950 border border-neutral-700 focus:border-[#A655F7] px-3 py-2.5 text-center font-mono text-lg tracking-[0.5em] text-white placeholder:text-neutral-700 focus:outline-none rounded-sm"
          />
          <div className="mt-2 mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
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
            <button type="submit" disabled={code.length !== 6 || checking} className={buttonClass("primary", "md", "flex-1")}>
              {checking ? "Checking..." : "Confirm"}
            </button>
            <button type="button" onClick={onCancel} className={buttonClass("secondary")}>
              Back
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
