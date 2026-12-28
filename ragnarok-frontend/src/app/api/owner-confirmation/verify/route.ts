import { NextRequest, NextResponse } from "next/server";
import { confirmOwnerCode } from "@/lib/subscription-confirmation";
import { LIMITS, clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

const FAILURE_MESSAGES = {
  invalid: "That code doesn't match. Check the latest email and try again.",
  expired: "This code has expired. Send a new one.",
  too_many_attempts: "Too many incorrect codes. Send a new one.",
} as const;

/** Checks the emailed owner code and returns a single-use grant for the action. */
export async function POST(req: NextRequest) {
  try {
    const { verificationId, code } = await req.json();
    if (typeof verificationId !== "string" || typeof code !== "string") {
      return NextResponse.json({ error: "Invalid request" }, { status: 400 });
    }

    const limited = await rateLimit(
      `owner-code-check:${clientIp(req)}`,
      LIMITS.subscriptionCodeCheckPerIp.limit,
      LIMITS.subscriptionCodeCheckPerIp.windowMs
    );
    if (limited) return limited;

    const result = await confirmOwnerCode(verificationId, code.trim());
    if (!result.ok) {
      return NextResponse.json({ error: FAILURE_MESSAGES[result.reason], code: result.reason }, { status: 400 });
    }

    return NextResponse.json({ grant: result.grant });
  } catch (error) {
    console.error("[ragnarok] Failed to confirm owner code:", error);
    return NextResponse.json({ error: "Could not check the code" }, { status: 500 });
  }
}
