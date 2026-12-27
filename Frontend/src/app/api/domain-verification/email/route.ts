import { NextRequest, NextResponse } from "next/server";
import { getVerification } from "@/lib/verification-store";
import { VERIFICATION_RELATIVE_HOST, verificationFileUrl } from "@/lib/domain-verification";
import { isEmailDeliveryEnabled, sendVerificationInstructionsEmail } from "@/lib/email";
import { LIMITS, clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";

/** Emails the verification steps to the address the verification was created for, never an arbitrary one. */
export async function POST(req: NextRequest) {
  if (!isEmailDeliveryEnabled()) {
    return NextResponse.json({ error: "Email delivery is not available" }, { status: 503 });
  }

  const { verificationId } = await req.json().catch(() => ({}));
  if (typeof verificationId !== "string" || !verificationId) {
    return NextResponse.json({ error: "Verification ID is required" }, { status: 400 });
  }

  const ipLimited = await rateLimit(
    `verify-email:ip:${clientIp(req)}`,
    LIMITS.verificationEmail.limit,
    LIMITS.verificationEmail.windowMs
  );
  if (ipLimited) return ipLimited;

  const record = await getVerification(verificationId);
  if (!record) {
    return NextResponse.json({ error: "Verification not found" }, { status: 404 });
  }

  const recordLimited = await rateLimit(
    `verify-email:record:${record.id}`,
    LIMITS.verificationEmail.limit,
    LIMITS.verificationEmail.windowMs
  );
  if (recordLimited) return recordLimited;

  const sent = await sendVerificationInstructionsEmail({
    email: record.email,
    target: record.target,
    token: record.token,
    relativeHost: VERIFICATION_RELATIVE_HOST,
    fileUrl: verificationFileUrl(record.target),
  });
  if (!sent) {
    return NextResponse.json({ error: "Could not send the email. Copy the steps instead." }, { status: 502 });
  }
  return NextResponse.json({ sent: true });
}
