"use client";

import React, { useState, useMemo, useEffect } from "react";
import { useRouter } from "next/navigation";
import type { ScanTier } from "@/lib/scan-tiers";
import { getScanCtaLabel, getTierConfig } from "@/lib/scan-tiers";
import { validateTarget, extractHostname, inferProtocol, isValidEmail } from "@/lib/validation";
import { TierSelector } from "@/components/TierSelector";
import { buttonClass } from "@/components/ui/Button";
import { DomainVerification } from "@/components/DomainVerification";
import { SubscriptionConfirmation } from "@/components/SubscriptionConfirmation";

interface VerificationChallenge {
  verificationId: string;
  recordHost: string;
  recordValue: string;
  target: string;
}

interface SubscriptionStep {
  verificationId: string;
  planName: string;
  maskedEmail?: string;
  emailUnavailable: boolean;
}

function Tooltip({ label, children }: { label: string; children: React.ReactNode }) {
  const [isOpen, setIsOpen] = useState(false);
  const [position, setPosition] = useState({ top: 0, left: 0 });
  const buttonRef = React.useRef<HTMLButtonElement>(null);
  const panelId = React.useId();

  const handleClick = () => {
    if (buttonRef.current) {
      const rect = buttonRef.current.getBoundingClientRect();
      setPosition({
        top: rect.bottom + 8,
        left: Math.min(rect.left, window.innerWidth - 280),
      });
    }
    setIsOpen(!isOpen);
  };

  return (
    <div className="inline-flex items-center">
      <button
        ref={buttonRef}
        type="button"
        onClick={handleClick}
        onBlur={() => setIsOpen(false)}
        onKeyDown={(e) => {
          if (e.key === "Escape") setIsOpen(false);
        }}
        aria-label={`About ${label}`}
        aria-expanded={isOpen}
        aria-controls={isOpen ? panelId : undefined}
        className="ml-1.5 inline-flex h-4 w-4 cursor-pointer items-center justify-center rounded-full border border-neutral-600 text-[10px] leading-none text-neutral-400 hover:border-brand-text hover:text-brand-text"
      >
        <span aria-hidden>?</span>
      </button>
      {isOpen && (
        <div
          id={panelId}
          role="note"
          className="fixed z-[100] w-72 rounded-sm border border-neutral-700 bg-neutral-900 p-4 text-xs shadow-2xl"
          style={{ top: position.top, left: position.left }}
        >
          {children}
        </div>
      )}
    </div>
  );
}

export function ScanStartForm({
  initialTier,
  initialTarget,
  emailEnabled,
}: {
  initialTier?: ScanTier;
  initialTarget?: string;
  emailEnabled?: boolean;
}) {
  const router = useRouter();
  const [target, setTarget] = useState(initialTarget ?? "");
  const [protocol, setProtocol] = useState<"https" | "http">(
    initialTarget ? inferProtocol(initialTarget) : "https"
  );
  const [email, setEmail] = useState("");
  const [tier, setTier] = useState<ScanTier>(initialTier ?? "free");
  const [darkWebMonitoring, setDarkWebMonitoring] = useState(false);
  const [aggressiveAuthorized, setAggressiveAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [verification, setVerification] = useState<VerificationChallenge | null>(null);
  const [challenge, setChallenge] = useState<VerificationChallenge | null>(null);
  const [verifiedId, setVerifiedId] = useState<string | null>(null);
  const [subscriptionStep, setSubscriptionStep] = useState<SubscriptionStep | null>(null);

  useEffect(() => {
    if (initialTarget) document.getElementById("scan-email")?.focus();
  }, [initialTarget]);

  const validation = useMemo(() => validateTarget(target), [target]);
  const emailValid = isValidEmail(email);
  const normalizedTarget = useMemo(
    () => (validation.valid ? extractHostname(target, protocol) : ""),
    [target, protocol, validation.valid]
  );
  const submitBlockedReason = useMemo(() => {
    if (!validation.valid) {
      if (validation.type === "empty") return "Enter a target to scan";
      return validation.message;
    }
    if (!email.trim()) return "Enter an email for the report";
    if (!emailValid) return "Enter a valid email address";
    if (tier === "premium" && !aggressiveAuthorized) {
      return "Authorize aggressive testing to continue";
    }
    return null;
  }, [validation, email, emailValid, tier, aggressiveAuthorized]);

  const startScan = async (verificationId?: string | null, subscriptionGrant?: string) => {
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: normalizedTarget,
        email: email.trim(),
        tier,
        darkWebMonitoring,
        verificationId: verificationId || undefined,
        subscriptionGrant,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (data.code === "SUBSCRIPTION_CONFIRMATION_REQUIRED" && verificationId && !subscriptionGrant) {
        await continueAfterVerification(verificationId);
        return;
      }
      if (data.code === "VERIFICATION_REQUIRED") {
        setVerifiedId(null);
        if (challenge) {
          setVerification(challenge);
        }
        setSubmitError("Domain ownership verification required");
        return;
      }
      setSubmitError(data.error || "Failed to start scan");
      return;
    }
    if (typeof data.id !== "string" || typeof data.url !== "string") {
      setSubmitError("Failed to start scan");
      return;
    }
    router.push(data.url);
  };

  /** Paid tiers check for an existing plan on this domain first, so subscribers spend a scan instead of paying again. */
  const continueAfterVerification = async (verificationId: string) => {
    if (tier === "free") {
      await startScan(verificationId);
      return;
    }
    const res = await fetch("/api/subscription-confirmation", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ verificationId, tier }),
    });
    const data = await res.json();
    if (!res.ok) {
      setVerification(null);
      setSubmitError(data.error || "Could not check your subscription");
      return;
    }
    if (!data.required) {
      await startScan(verificationId);
      return;
    }
    setVerification(null);
    setSubscriptionStep({
      verificationId,
      planName: data.planName,
      maskedEmail: data.maskedEmail,
      emailUnavailable: Boolean(data.emailUnavailable),
    });
  };

  const handleStartWithPlan = async (grant: string) => {
    if (!subscriptionStep) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      await startScan(subscriptionStep.verificationId, grant);
    } catch {
      setSubmitError("Something went wrong. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!validation.valid || !emailValid) return;

    setSubmitting(true);
    setSubmitError(null);

    try {
      if (verifiedId) {
        await continueAfterVerification(verifiedId);
        return;
      }

      const res = await fetch("/api/domain-verification", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: normalizedTarget,
          email: email.trim(),
          verificationId: challenge?.verificationId,
          token: challenge?.recordValue,
        }),
      });
      const data = await res.json();

      if (!res.ok) {
        setSubmitError(data.error || "Verification check failed");
        return;
      }

      if (!data.required) {
        setVerifiedId(data.verificationId);
        await continueAfterVerification(data.verificationId);
        return;
      }

      const nextChallenge: VerificationChallenge = {
        verificationId: data.verificationId,
        recordHost: data.recordHost,
        recordValue: data.recordValue,
        target: data.target,
      };
      setChallenge(nextChallenge);
      setVerification(nextChallenge);
    } catch {
      setSubmitError("Something went wrong. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerified = async (verificationId: string) => {
    setVerifiedId(verificationId);
    setSubmitting(true);
    setSubmitError(null);
    try {
      await continueAfterVerification(verificationId);
    } catch {
      setSubmitError("Something went wrong. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  const invalidateOwnership = () => {
    setVerifiedId(null);
    setVerification(null);
    setChallenge(null);
    setSubscriptionStep(null);
  };

  const handleReset = () => {
    setTarget("");
    setEmail("");
    setTier("free");
    setProtocol("https");
    setDarkWebMonitoring(false);
    setAggressiveAuthorized(false);
    setSubmitError(null);
    setVerification(null);
    setChallenge(null);
    setVerifiedId(null);
    setSubscriptionStep(null);
  };

  return (
          <div className="border border-neutral-800 bg-neutral-900 rounded-sm">
            <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <div aria-hidden className="h-2 w-2 rounded-full bg-[#A655F7] pulse-glow" />
                <h1 className="text-white text-sm font-normal">Start a scan</h1>
              </div>
              <span className="text-xs text-neutral-500">v1.1.0</span>
            </div>

            <div className="p-5">
              {verification ? (
                <DomainVerification
                  target={verification.target}
                  email={email.trim()}
                  recordHost={verification.recordHost}
                  recordValue={verification.recordValue}
                  verificationId={verification.verificationId}
                  tierName={getTierConfig(tier).name}
                  emailEnabled={emailEnabled}
                  onVerified={handleVerified}
                  onCancel={() => setVerification(null)}
                />
              ) : subscriptionStep ? (
                <SubscriptionConfirmation
                  verificationId={subscriptionStep.verificationId}
                  target={normalizedTarget}
                  tier={tier}
                  tierName={getTierConfig(tier).name}
                  planName={subscriptionStep.planName}
                  maskedEmail={subscriptionStep.maskedEmail}
                  emailUnavailable={subscriptionStep.emailUnavailable}
                  starting={submitting}
                  startError={submitError}
                  onStart={handleStartWithPlan}
                  onBack={() => {
                    setSubscriptionStep(null);
                    setSubmitError(null);
                  }}
                />
              ) : (
              <form onSubmit={handleSubmit}>
                  <div className="mb-5">
                    <div className="mb-2 flex items-center justify-between">
                      <div className="flex items-center">
                        <label htmlFor="scan-target" className="text-xs text-neutral-400 uppercase tracking-wider">
                          Target
                        </label>
                        <Tooltip label="the target">
                          <p className="text-neutral-300 mb-2">Enter a public domain, URL, or IP address.</p>
                          <p className="text-neutral-500 text-[11px]">
                            Example: <span className="text-neutral-300 font-mono">example.com</span>
                          </p>
                          <p className="text-neutral-500 text-[11px] mt-2">
                            HTTPS is used unless you paste an http:// URL.
                          </p>
                        </Tooltip>
                      </div>
                      {validation.type !== "empty" && (
                        <span
                          id="scan-target-status"
                          className={`text-xs ${validation.valid ? "text-emerald-400" : "text-amber-400"}`}
                        >
                          {validation.message}
                        </span>
                      )}
                    </div>
                    <input
                        id="scan-target"
                        type="text"
                        value={target}
                        aria-invalid={validation.type !== "empty" && !validation.valid}
                        aria-describedby={validation.type !== "empty" ? "scan-target-status" : undefined}
                        onChange={(e) => {
                          const value = e.target.value;
                          setTarget(value);
                          setProtocol(inferProtocol(value));
                          invalidateOwnership();
                        }}
                        placeholder="example.com"
                        spellCheck={false}
                        autoComplete="url"
                        className={`w-full cursor-text bg-neutral-950 border px-3 py-2.5 text-white placeholder:text-neutral-600 focus:outline-none rounded-sm ${
                          validation.type === "empty"
                            ? "border-neutral-700 focus:border-[#A655F7]"
                            : validation.valid
                            ? "border-emerald-500/50 focus:border-emerald-500"
                            : "border-amber-500/50 focus:border-amber-500"
                        }`}
                      />
                  </div>

                  <TierSelector
                    selected={tier}
                    onSelect={(next) => {
                      setTier(next);
                      if (next !== "premium") setAggressiveAuthorized(false);
                    }}
                  />

                  {tier !== "free" && (
                    <p className="mb-5 border-l-2 border-[#A655F7]/60 pl-3 text-[11px] text-neutral-300 leading-relaxed">
                      The scan runs first at no charge. When it finishes you see severity counts and every finding
                      title for {normalizedTarget || "your domain"}, then decide whether to unlock the full report
                      for {getTierConfig(tier).priceLabel}. Already on a plan for this domain? We&apos;ll email you a
                      code to use one of its included scans instead.
                    </p>
                  )}

                  {tier === "premium" && (
                    <div className="mb-5">
                      <label
                        className={`flex items-start gap-3 cursor-pointer border px-3 py-2.5 rounded-sm transition-all has-[:focus-visible]:outline has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-brand-text ${
                          aggressiveAuthorized
                            ? "border-amber-500/60 bg-amber-500/10"
                            : "border-amber-500/50 bg-neutral-950 hover:border-amber-500/70 hover:bg-amber-500/[0.04]"
                        }`}
                      >
                        <input
                          type="checkbox"
                          className="sr-only"
                          checked={aggressiveAuthorized}
                          onChange={(e) => setAggressiveAuthorized(e.target.checked)}
                        />
                        <div
                          aria-hidden
                          className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-sm border transition-colors ${
                            aggressiveAuthorized
                              ? "border-amber-500 bg-amber-500"
                              : "border-amber-500/70 bg-transparent"
                          }`}
                        >
                          {aggressiveAuthorized && (
                            <svg className="h-3 w-3 text-neutral-950" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M5 13l4 4L19 7" />
                            </svg>
                          )}
                        </div>
                        <div>
                          <div className="text-xs uppercase tracking-wider text-amber-400">
                            Authorize aggressive testing
                          </div>
                          <div className="text-[11px] mt-0.5 text-neutral-400">
                            I own this target or am explicitly authorized to run active exploitation against it.
                          </div>
                        </div>
                      </label>
                    </div>
                  )}

                  <div className="mb-5">
                    <label
                      className={`flex items-start gap-3 border px-3 py-2.5 rounded-sm transition-all has-[:focus-visible]:outline has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-brand-text ${
                        tier === "free" ? "cursor-pointer" : "cursor-default"
                      } ${
                        darkWebMonitoring || tier !== "free"
                          ? "border-[#A655F7]/50 bg-[#A655F7]/5"
                          : "border-neutral-700 bg-neutral-950 hover:border-neutral-600 hover:bg-neutral-900"
                      }`}
                    >
                      <input
                        type="checkbox"
                        className="sr-only"
                        checked={darkWebMonitoring || tier !== "free"}
                        disabled={tier !== "free"}
                        onChange={(e) => setDarkWebMonitoring(e.target.checked)}
                      />
                      <div
                        aria-hidden
                        className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-sm border transition-colors ${
                          darkWebMonitoring || tier !== "free"
                            ? "border-[#A655F7] bg-[#A655F7]"
                            : "border-neutral-600 bg-neutral-900"
                        }`}
                      >
                        {(darkWebMonitoring || tier !== "free") && (
                          <svg className="h-3 w-3 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M5 13l4 4L19 7" />
                          </svg>
                        )}
                      </div>
                      <div>
                        <div
                          className={`text-xs uppercase tracking-wider transition-colors ${
                            darkWebMonitoring || tier !== "free" ? "text-[#E3CAFE]" : "text-neutral-400"
                          }`}
                        >
                          Dark web monitoring
                        </div>
                        <div
                          className="text-[11px] mt-0.5 text-neutral-400"
                        >
                          {tier === "free"
                            ? "Scan the Dark Web for exposed data related to your target"
                            : `Included on ${getTierConfig("standard").name} and ${getTierConfig("premium").name}`}
                        </div>
                      </div>
                    </label>
                  </div>

                  <div className="mb-5">
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <div className="flex items-center">
                        <label htmlFor="scan-email" className="text-xs text-neutral-400 uppercase tracking-wider">
                          Email for report
                        </label>
                        <Tooltip label="the report email">
                          <p className="text-neutral-300 mb-2">Used for ownership verification and as the contact on this scan. The report opens on the scan page; you get an email link when it finishes if delivery is enabled.</p>
                          <p className="text-neutral-500 text-[11px] mt-2">
                            Every new target needs proof of ownership: a DNS TXT record or a file on the site.
                            Scanning a client&apos;s domain works the same way, from your own email.
                          </p>
                        </Tooltip>
                      </div>
                      {email.trim() && (
                        <span
                          id="scan-email-status"
                          className={`text-xs ${emailValid ? "text-emerald-400" : "text-amber-400"}`}
                        >
                          {emailValid ? "Valid email" : "Invalid email"}
                        </span>
                      )}
                    </div>
                    <input
                      id="scan-email"
                      type="email"
                      value={email}
                      aria-invalid={Boolean(email.trim()) && !emailValid}
                      aria-describedby={`${email.trim() ? "scan-email-status " : ""}scan-email-hint`}
                      onChange={(e) => {
                        setEmail(e.target.value);
                        invalidateOwnership();
                      }}
                      placeholder="your@email.com"
                      spellCheck={false}
                      autoComplete="email"
                      className={`w-full cursor-text bg-neutral-950 border px-3 py-2.5 text-white placeholder:text-neutral-600 focus:outline-none rounded-sm ${
                        !email.trim()
                          ? "border-neutral-700 focus:border-[#A655F7]"
                          : emailValid
                          ? "border-emerald-500/50 focus:border-emerald-500"
                          : "border-amber-500/50 focus:border-amber-500"
                      }`}
                    />
                    <p id="scan-email-hint" className="mt-2 text-[11px] text-neutral-400 leading-relaxed">
                      You&apos;ll prove ownership of the target with a DNS record or a file before the scan
                      starts.
                    </p>
                  </div>

                  {submitError && (
                    <div role="alert" className="mb-4 border border-red-500/30 bg-red-500/5 rounded-sm p-3 text-xs text-red-300">
                      {submitError}
                    </div>
                  )}

                  <div className="flex items-center gap-3">
                    <button
                      type="submit"
                      disabled={Boolean(submitBlockedReason) || submitting}
                      aria-describedby={submitBlockedReason && !submitting ? "scan-submit-reason" : undefined}
                      className={buttonClass("primary", "md", "flex-1")}
                    >
                      {submitting ? "Starting..." : getScanCtaLabel(tier)}
                    </button>
                    <button
                      type="button"
                      onClick={handleReset}
                      className={buttonClass("secondary")}
                    >
                      Reset
                    </button>
                  </div>
                  {submitBlockedReason && !submitting && (
                    <p id="scan-submit-reason" className="mt-2 text-[11px] text-neutral-400">
                      {submitBlockedReason}
                    </p>
                  )}
                </form>
              )}
            </div>
          </div>
  );
}
