import { NextResponse, type NextRequest } from "next/server";
import { getStore } from "./db/store";

export function clientIp(req: NextRequest): string {
  const forwarded = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  return forwarded || req.headers.get("x-real-ip")?.trim() || "unknown";
}

/**
 * Fixed-window limiter backed by the shared store. Returns a 429 response when the
 * caller is over the limit, otherwise null.
 */
export async function rateLimit(key: string, limit: number, windowMs: number): Promise<NextResponse | null> {
  const { count, resetAt } = await getStore().hit(key, windowMs);
  if (count <= limit) return null;
  const retryAfter = Math.max(1, Math.ceil((resetAt - Date.now()) / 1000));
  return NextResponse.json(
    { error: "Too many requests. Please wait and try again.", code: "RATE_LIMITED" },
    { status: 429, headers: { "Retry-After": String(retryAfter) } }
  );
}

const HOUR = 60 * 60 * 1000;

export const LIMITS = {
  scanPerIp: { limit: 20, windowMs: HOUR },
  scanPerTarget: { limit: 6, windowMs: HOUR },
  verificationPerIp: { limit: 60, windowMs: HOUR },
  verificationEmail: { limit: 3, windowMs: HOUR },
  subscriptionCodeEmail: { limit: 5, windowMs: HOUR },
  subscriptionCodeCheckPerIp: { limit: 30, windowMs: HOUR },
} as const;
