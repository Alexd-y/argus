import { NextResponse } from "next/server";
import { getSystemStatus } from "@/lib/system-status";

export const runtime = "nodejs";

export async function GET() {
  const status = await getSystemStatus();
  return NextResponse.json(status, { headers: { "Cache-Control": "no-store" } });
}
