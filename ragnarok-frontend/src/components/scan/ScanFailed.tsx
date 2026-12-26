"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import type { ScanData } from "@/lib/scan-types";
import { ButtonLink, buttonClass } from "@/components/ui/Button";
import { getTierConfig } from "@/lib/scan-tiers";
import { DomainVerification } from "@/components/DomainVerification";
import { OwnerCodeConfirmation } from "@/components/scan/OwnerCodeConfirmation";
import { useOwnershipGate, type OwnershipProof } from "@/components/scan/useOwnershipGate";

interface ScanFailedProps {
  scan: ScanData;
}

export function ScanFailed({ scan }: ScanFailedProps) {
  const router = useRouter();
  const [retrying, setRetrying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const gate = useOwnershipGate(scan.target, scan.email);
  const tier = getTierConfig(scan.tier);
  const unpublished = scan.errorCode === "unpublished";
  const requestHref = `https://svalbard.ca/contact?intent=pentest&message=${encodeURIComponent(
    `I'd like a Ragnarøk assessment of ${scan.target}.`
  )}`;

  const doRetry = async ({ verificationId, subscriptionGrant }: OwnershipProof) => {
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: scan.target,
        email: scan.email,
        tier: scan.tier,
        parentScanId: scan.id,
        darkWebMonitoring: scan.darkWebMonitoring,
        retest: scan.paid && scan.tier !== "free",
        verificationId,
        subscriptionGrant,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error || "Could not retry scan");
      return;
    }
    if (data.url) {
      router.push(data.url);
    }
  };

  const handleRetry = async () => {
    setRetrying(true);
    setError(null);
    try {
      // A paid retest requires domain + email ownership; a fresh (free) scan
      // requires only domain ownership. The server enforces the right level.
      await gate.run(doRetry, "retest", scan.paid && scan.tier !== "free");
    } finally {
      setRetrying(false);
    }
  };

  return (
    <div className="space-y-6 text-center py-4">
      {unpublished ? (
        <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-neutral-800 border border-neutral-700">
          <svg className="w-8 h-8 text-neutral-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 2m6-2a9 9 0 11-18 0 9 9 0 0118 0z" />
          </svg>
        </div>
      ) : (
        <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-red-500/10 border border-red-500/30">
          <svg className="w-8 h-8 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
          </svg>
        </div>
      )}

      <div>
        <h2 className="text-xl text-white font-medium mb-2">
          {unpublished ? "No published assessment yet" : "Scan Failed"}
        </h2>
        <p className="text-neutral-500 text-xs mb-1">
          Target: <span className="text-neutral-300">{scan.target}</span>
        </p>
        <p className="text-neutral-500 text-xs mb-4">
          Tier: <span className="text-neutral-300">{tier.name}</span>
        </p>
        {unpublished ? (
          <div className="border border-neutral-700 bg-neutral-900 rounded p-4 text-left max-w-md mx-auto space-y-2">
            <p className="text-sm text-neutral-200">
              Ragnarøk only reports findings from assessments that have been run and published for a target.
              There isn&apos;t one for <span className="text-white">{scan.target}</span> yet, so no findings are
              shown and no scan was charged.
            </p>
            <p className="text-xs text-neutral-500">
              Request an assessment and we&apos;ll let you know when the report is ready.
            </p>
          </div>
        ) : (
          <div className="border border-red-500/30 bg-red-500/5 rounded p-4 text-left max-w-md mx-auto">
            <p className="text-sm text-red-300">
              {scan.error || "An unexpected error occurred during the scan."}
            </p>
          </div>
        )}
      </div>

      {error && (
        <p className="text-xs text-red-400">{error}</p>
      )}

      {gate.error && <p className="text-xs text-red-400">{gate.error}</p>}
      {gate.domainChallenge && (
        <div className="max-w-md mx-auto text-left">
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
      )}
      {gate.codeChallenge && (
        <div className="max-w-md mx-auto text-left">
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
      )}

      <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 justify-center max-w-md mx-auto">
        {unpublished ? (
          <a
            href={requestHref}
            className={buttonClass("primary", "md", "flex-1")}
          >
            Request an assessment
          </a>
        ) : (
          <button
            onClick={handleRetry}
            disabled={retrying || gate.busy}
            className={buttonClass("primary", "md", "flex-1")}
          >
            {retrying ? "Starting..." : "Retry Scan"}
          </button>
        )}
        <ButtonLink href="/start" variant="secondary" className="flex-1">
          Start a new scan
        </ButtonLink>
      </div>

      <p className="text-xs text-neutral-600">
        Need help?{" "}
        <a href="https://svalbard.ca/contact?intent=other" className="text-brand-text hover:text-[#b875f8] underline">
          Contact support
        </a>
      </p>
    </div>
  );
}
