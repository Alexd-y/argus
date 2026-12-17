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
 *
 * `busy` is true for the whole flow (while either challenge is open). Callers must
 * disable BOTH sibling actions on it: one gate instance drives several actions
 * (retest + billing), and a new flow started mid-challenge would cross-wire the
 * shared pending action with the open challenge's grant. `run` also ignores a
 * call made while a flow is already in progress.
 */
export function useOwnershipGate(target: string, email: string) {
  const [domainChallenge, setDomainChallenge] = useState<OwnershipDomainChallenge | null>(null);
  const [codeChallenge, setCodeChallenge] = useState<OwnershipCodeChallenge | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<((proof: OwnershipProof) => Promise<void> | void) | null>(null);
  const vidRef = useRef<string | null>(null);
  const actionRef = useRef<OwnerAction>("retest");
  const emailFactorRef = useRef(true);

  const reset = useCallback(() => {
    pending.current = null;
    vidRef.current = null;
    setDomainChallenge(null);
    setCodeChallenge(null);
    setBusy(false);
  }, []);

  const finish = useCallback(
    async (proof: OwnershipProof) => {
      const fn = pending.current;
      pending.current = null;
      vidRef.current = null;
      setDomainChallenge(null);
      setCodeChallenge(null);
      try {
        if (fn) await fn(proof);
      } catch {
        // The action's own HTTP errors are handled inside it (res.ok branches);
        // this only catches a network-layer rejection that would otherwise vanish.
        setError("Something went wrong completing that action. Please try again.");
      } finally {
        setBusy(false);
      }
    },
    []
  );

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
        reset();
      } catch {
        setError("Could not start confirmation. Try again.");
        reset();
      }
    },
    [finish, reset]
  );

  const run = useCallback(
    async (
      actionFn: (proof: OwnershipProof) => Promise<void> | void,
      action: OwnerAction,
      requireEmailFactor = true
    ) => {
      // In-flight guard: one gate drives several actions; don't start a second
      // while a challenge/flow is open (would cross-wire the shared pending action).
      if (pending.current || busy) return;
      setError(null);
      setBusy(true);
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
          reset();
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
        reset();
      }
    },
    [target, email, busy, proceedAfterDomain, reset]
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
    setError(null);
    reset();
  }, [reset]);

  return { domainChallenge, codeChallenge, error, busy, run, onDomainVerified, onCodeConfirmed, clear };
}
