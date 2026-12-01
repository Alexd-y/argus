import { NextRequest, NextResponse } from "next/server";
import { getScan, isScanUnlocked } from "@/lib/scans";
import { getTierConfig } from "@/lib/scan-tiers";
import { buildReportPdf } from "@/lib/report";
import { proxyDownloadScanReport, tierToReportTier } from "@/lib/backend/client";

export const runtime = "nodejs";

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  const scan = await getScan(id);

  if (!scan) {
    return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  }

  if (scan.status !== "complete") {
    return NextResponse.json({ error: "Report not ready" }, { status: 400 });
  }

  if (!isScanUnlocked(scan)) {
    return NextResponse.json(
      { error: "Subscribe to unlock and download the full report" },
      { status: 403 }
    );
  }

  const tier = getTierConfig(scan.tier);
  const safeTarget = scan.target.replace(/[^a-zA-Z0-9.-]/g, "_");
  const filename = `ragnarok-${safeTarget}-${tier.slug}.pdf`;

  // Backend-driven scan: stream the official ARGUS report. Falls back to the
  // in-process branded PDF (built from the same real findings) on any failure.
  if (scan.backendScanId) {
    const format = (req.nextUrl.searchParams.get("format") || "pdf").trim();
    const proxied = await proxyDownloadScanReport(scan.backendScanId, {
      format,
      tier: tierToReportTier(scan.tier),
    });
    if (proxied.ok) {
      return new NextResponse(Buffer.from(proxied.body), {
        headers: {
          "Content-Type": proxied.contentType,
          "Content-Disposition":
            proxied.contentDisposition || `attachment; filename="${filename}"`,
        },
      });
    }
    // else: fall through to the in-process report below.
  }

  const body = buildReportPdf(scan);
  return new NextResponse(Buffer.from(body), {
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}
