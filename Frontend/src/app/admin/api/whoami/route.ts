import { NextResponse } from "next/server";

import { tryGetServerAdminSession } from "@/services/admin/serverSession";

/**
 * Client-reachable authoritative role resolver.
 *
 * The client role gate (`AdminRouteGuard`) historically trusted ONLY the
 * non-HttpOnly `argus.admin.role` UX cookie. On a plain-HTTP (or otherwise
 * cookie-quirky) deployment that cookie can fail to reach the browser while the
 * authoritative HttpOnly session cookie persists — the gate then wrongly bounces
 * a valid admin to `/admin/forbidden`. This route lets the client resolve the
 * role from the real session (server-side `whoami`) so transport quirks of the UX
 * cookie can no longer forbid a validly-authenticated admin.
 *
 * Returns `{ role }` (200) for a signed-in admin, or `{ role: null }` (401).
 */
export const dynamic = "force-dynamic";

export async function GET(): Promise<NextResponse> {
  const session = await tryGetServerAdminSession();
  if (!session || session.role === null) {
    return NextResponse.json({ role: null }, { status: 401 });
  }
  return NextResponse.json({ role: session.role }, { status: 200 });
}
