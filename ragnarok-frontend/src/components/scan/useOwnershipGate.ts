"use client";

import { useCallback, useRef, useState } from "react";

export type OwnerAction = "billing" | "retest";

export interface OwnershipDomainChallenge {
  verificationId: string;
  recordHost: string;
  recordValue: string;
  target: string;
}

export interface OwnershipCodeChallenge {
  verificationId: string;
  action: OwnerAction;
  maskedEmail?: string;
  emailUnavailable?: boolean;
}

/** What a gated action receives once both factors are satisfied. */
export interface OwnershipProof {
  verificationId: string;
  subscriptionGrant?: string;
}

/**
 * Client-side companion to the server's two-factor gate for owner-only actions
 * (manage billing, retest). It runs, in order:
 *   1. domain ownership  -> POST /api/domain-verification  (renders <DomainVerification> if required)
 *   2. email ownership    -> POST /api/owner-confirmation    (renders <OwnerCodeConfirmation> if required)
 * then runs the action with { verificationId, subscriptionGrant }. Under the
 * test-stand bypass both steps return required:false and the action runs directly.
 */
export function useOwnershipGate(target: string, email: string) {
  const [domainChallenge, setDomainChallenge] = useState<OwnershipDomainChallenge | null>(null);
  const [codeChallenge, setCodeChallenge] = useState<OwnershipCodeChallenge | null>(null);
  const [error, setError] = useState<string | null>(null);
  const pending = useRef<((proof: OwnershipProof) => Promise<void> | void) | null>(null);
  const vidRef = useRef<string | null>(null);
  const actionRef = useRef<OwnerAction>("retest");
  const emailFactorRef = useRef(true);

  const finish = useCallback(async (proof: OwnershipProof) => {
    const fn = pending.current;
    pending.current = null;
    vidRef.current = null;
    setDomainChallenge(null);
    setCodeChallenge(null);
    if (fn) await fn(proof);
  }, []);

  const proceedAfterDomain = useCallback(
    async (verificationId: string) => {
      vidRef.current = verificationId;
      setDomainChallenge(null);
      // Domain-only actions (e.g. a free-scan retry) stop here — no email factor.
      if (!emailFactorRef.current) {
        await finish({ verificationId });
        return;
      }
      try {
        const res = await fetch("/api/owner-confirmation", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ verificationId, action: actionRef.current }),
        });
        const data = await res.json();
        if (res.ok && data.required === false) {
          await finish({ verificationId });
          return;
        }
        if (res.ok && data.required) {
          setCodeChallenge({
            verificationId,
            action: actionRef.current,
            maskedEmail: data.maskedEmail,
            emailUnavailable: data.emailUnavailable,
          });
          return;
        }
        setError(data?.error || "Could not send a confirmation code.");
        pending.current = null;
      } catch {
        setError("Could not start confirmation. Try again.");
        pending.current = null;
      }
    },
    [finish]
  );

  const run = useCallback(
    async (
      actionFn: (proof: OwnershipProof) => Promise<void> | void,
      action: OwnerAction,
      requireEmailFactor = true
    ) => {
      setError(null);
      pending.current = actionFn;
      actionRef.current = action;
      emailFactorRef.current = requireEmailFactor;
      try {
        const res = await fetch("/api/domain-verification", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, email }),
        });
        const data = await res.json();
        if (!res.ok || typeof data.verificationId !== "string") {
          setError(data?.error || "Could not start domain verification.");
          pending.current = null;
          return;
        }
        if (data.required === false) {
          await proceedAfterDomain(data.verificationId);
          return;
        }
        setDomainChallenge({
          verificationId: data.verificationId,
          recordHost: data.recordHost,
          recordValue: data.recordValue,
          target: data.target ?? target,
        });
      } catch {
        setError("Could not start domain verification. Try again.");
        pending.current = null;
      }
    },
    [target, email, proceedAfterDomain]
  );

  const onDomainVerified = useCallback(
    async (verificationId: string) => {
      await proceedAfterDomain(verificationId);
    },
    [proceedAfterDomain]
  );

  const onCodeConfirmed = useCallback(
    async (grant: string) => {
      const verificationId = vidRef.current;
      if (!verificationId) return;
      await finish({ verificationId, subscriptionGrant: grant });
    },
    [finish]
  );

  const clear = useCallback(() => {
    pending.current = null;
    vidRef.current = null;
    setDomainChallenge(null);
    setCodeChallenge(null);
    setError(null);
  }, []);

  return { domainChallenge, codeChallenge, error, run, onDomainVerified, onCodeConfirmed, clear };
}
