"use client";

import { useState } from "react";
import { VERIFICATION_RELATIVE_HOST, verificationFileUrl } from "@/lib/domain-verification";

interface DomainVerificationProps {
  target: string;
  email: string;
  recordHost: string;
  recordValue: string;
  verificationId: string;
  tierName?: string;
  emailEnabled?: boolean;
  onVerified: (verificationId: string) => void;
  onCancel: () => void;
}

type EmailState = "idle" | "sending" | "sent" | "failed";

function instructionsText(target: string, recordValue: string, fileUrl: string): string {
  return [
    `Please add one of these so we can run an external security scan of ${target}:`,
    "",
    "DNS TXT record",
    `  Host / Name: ${VERIFICATION_RELATIVE_HOST}`,
    `  Value: ${recordValue}`,
    "",
    `Or serve a file at ${fileUrl} containing only:`,
    `  ${recordValue}`,
  ].join("\n");
}

type VerifyMethod = "dns" | "file";

function CopyField({
  label,
  value,
  hint,
  emphasize,
}: {
  label: string;
  value: string;
  hint?: string;
  emphasize?: boolean;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Fallback for restricted clipboard contexts
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }
  };

  return (
    <div className="border border-neutral-700 bg-neutral-950 rounded p-3">
      <div className="flex items-center justify-between gap-2 mb-1">
        <div className="text-[10px] text-neutral-500 uppercase tracking-wider">{label}</div>
        <button
          type="button"
          onClick={handleCopy}
          className="cursor-pointer shrink-0 rounded-sm border border-neutral-700 px-2 py-0.5 text-[10px] uppercase tracking-wider text-neutral-400 hover:border-[#A655F7]/50 hover:text-white"
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <div
        className={`text-xs font-mono break-all ${
          emphasize ? "text-[#E3CAFE]" : "text-white"
        }`}
      >
        {value}
      </div>
      {hint && <div className="text-[10px] text-neutral-600 mt-1">{hint}</div>}
    </div>
  );
}

export function DomainVerification({
  target,
  email,
  recordValue,
  verificationId,
  tierName,
  emailEnabled,
  onVerified,
  onCancel,
}: DomainVerificationProps) {
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [method, setMethod] = useState<VerifyMethod>("dns");
  const [emailState, setEmailState] = useState<EmailState>("idle");
  const fileUrl = verificationFileUrl(target);
  const forwardHref = `mailto:?subject=${encodeURIComponent(`Ownership check for ${target}`)}&body=${encodeURIComponent(
    instructionsText(target, recordValue, fileUrl)
  )}`;

  const handleEmailMe = async () => {
    setEmailState("sending");
    try {
      const res = await fetch("/api/domain-verification/email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verificationId }),
      });
      setEmailState(res.ok ? "sent" : "failed");
    } catch {
      setEmailState("failed");
    }
  };

  const handleVerify = async () => {
    setChecking(true);
    setError(null);
    try {
      const res = await fetch("/api/domain-verification/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          verificationId,
          target,
          email,
          token: recordValue,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.verified || typeof data.verificationId !== "string") {
        setError(data.error || "Verification failed");
        return;
      }
      onVerified(data.verificationId);
    } catch {
      setError("Could not verify ownership. Try again shortly.");
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="border border-amber-500/30 bg-amber-500/5 rounded p-4">
      <h3 className="text-amber-200 font-medium text-sm mb-2">Verify domain ownership</h3>
      {tierName && (
        <p className="text-[11px] text-neutral-500 mb-3">
          Starting <span className="text-neutral-300">{tierName}</span> for{" "}
          <span className="text-neutral-300">{target}</span>
        </p>
      )}
      <p className="text-xs text-neutral-400 mb-4 leading-relaxed">
        Prove you control <span className="text-neutral-300">{target}</span> with a DNS TXT record or a
        file on the site, then verify. The value is unique to{" "}
        <span className="text-neutral-300">{email}</span> and this domain.
      </p>
      <p className="text-[11px] text-neutral-500 mb-4 leading-relaxed">
        Scanning a client&apos;s domain? This is the path for you — either method works from your own
        email, as long as the client gives you DNS or file access.
      </p>

      <div className="flex gap-2 mb-4">
        <button
          type="button"
          onClick={() => setMethod("dns")}
          className={`flex-1 cursor-pointer px-3 py-2 text-xs rounded-sm border ${
            method === "dns"
              ? "border-[#A655F7] bg-[#A655F7]/10 text-white"
              : "border-neutral-700 text-neutral-400 hover:text-white"
          }`}
        >
          DNS TXT
        </button>
        <button
          type="button"
          onClick={() => setMethod("file")}
          className={`flex-1 cursor-pointer px-3 py-2 text-xs rounded-sm border ${
            method === "file"
              ? "border-[#A655F7] bg-[#A655F7]/10 text-white"
              : "border-neutral-700 text-neutral-400 hover:text-white"
          }`}
        >
          File
        </button>
      </div>

      <div className="space-y-3 mb-4">
        {method === "dns" ? (
          <>
            <div className="border border-neutral-700 bg-neutral-950 rounded p-3">
              <div className="text-[10px] text-neutral-500 uppercase tracking-wider mb-1">Record type</div>
              <div className="text-xs text-white font-mono">TXT</div>
            </div>
            <CopyField
              label="Host / Name"
              value={VERIFICATION_RELATIVE_HOST}
              hint={`Most DNS panels append ${target} automatically — do not paste the full domain.`}
            />
          </>
        ) : (
          <CopyField
            label="File URL"
            value={fileUrl}
            hint="Create this file over HTTPS. The body must be the value below, nothing else."
          />
        )}
        <CopyField label="Value" value={recordValue} emphasize />
      </div>

      <p className="text-[11px] text-neutral-400 mb-4 leading-relaxed">
        {method === "dns"
          ? "DNS changes usually appear within a few minutes; some providers take up to an hour. "
          : "The file is checked as soon as you press verify. "}
        You can leave this page: the value stays the same for this email and domain, so enter them again when
        you come back.
      </p>

      <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px]">
        <a href={forwardHref} className="text-[#E3CAFE] underline underline-offset-2 hover:text-white">
          Send these steps to whoever manages DNS
        </a>
        {emailEnabled && (
          <button
            type="button"
            onClick={handleEmailMe}
            disabled={emailState === "sending" || emailState === "sent"}
            className="cursor-pointer text-[#E3CAFE] underline underline-offset-2 hover:text-white disabled:cursor-default disabled:no-underline disabled:text-neutral-400"
          >
            {emailState === "sending"
              ? "Sending..."
              : emailState === "sent"
              ? `Sent to ${email}`
              : "Email me these steps"}
          </button>
        )}
        {emailState === "failed" && (
          <span role="alert" className="text-red-300">
            Could not send the email. Copy the steps instead.
          </span>
        )}
      </div>

      {error && (
        <div className="mb-3 border border-red-500/30 bg-red-500/5 rounded p-3 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="flex flex-col sm:flex-row gap-2">
        <button
          type="button"
          onClick={handleVerify}
          disabled={checking}
          className="flex-1 cursor-pointer bg-brand-fill px-4 py-2.5 text-white font-medium hover:bg-brand-fill-hover disabled:opacity-60 rounded-sm text-sm"
        >
          {checking ? "Checking..." : "Verify & Continue"}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="cursor-pointer px-4 py-2.5 text-neutral-400 border border-neutral-700 hover:text-white rounded-sm text-sm"
        >
          Back
        </button>
      </div>
    </div>
  );
}
