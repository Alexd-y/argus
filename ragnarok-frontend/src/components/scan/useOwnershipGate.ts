"use client";

import { useCallback, useRef, useState } from "react";

export interface OwnershipChallenge {
  verificationId: string;
  recordHost: string;
  recordValue: string;
  target: string;
}

/**
 * Client-side companion to the server's `hasOwnershipProof` gate. Owner-only
 * actions (retest, manage billing) must carry a `verificationId` proving control
 * of the target domain. This hook obtains one via `/api/domain-verification`:
 *
 * - If verification is not required (already verified, or the test-stand bypass),
 *   it runs the action immediately with the returned id.
 * - Otherwise it surfaces a `challenge`; the component renders <DomainVerification>
 *   and calls `onVerified` once the user completes it, which runs the pending action.
 */
export function useOwnershipGate(target: string, email: string) {
  const [challenge, setChallenge] = useState<OwnershipChallenge | null>(null);
  const pending = useRef<((verificationId: string) => Promise<void> | void) | null>(null);

  const run = useCallback(
    async (action: (verificationId: string) => Promise<void> | void) => {
      const res = await fetch("/api/domain-verification", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, email }),
      });
      const data = await res.json();
      if (!res.ok || typeof data.verificationId !== "string") {
        throw new Error(data?.error || "Could not start domain verification");
      }
      if (data.required === false) {
        await action(data.verificationId);
        return;
      }
      pending.current = action;
      setChallenge({
        verificationId: data.verificationId,
        recordHost: data.recordHost,
        recordValue: data.recordValue,
        target: data.target ?? target,
      });
    },
    [target, email]
  );

  const onVerified = useCallback(async (verificationId: string) => {
    const action = pending.current;
    pending.current = null;
    setChallenge(null);
    if (action) await action(verificationId);
  }, []);

  const clear = useCallback(() => {
    pending.current = null;
    setChallenge(null);
  }, []);

  return { challenge, run, onVerified, clear };
}
