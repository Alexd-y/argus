import { NextRequest, NextResponse } from "next/server";
import { getScan, isScanUnlocked } from "@/lib/scans";
import { getTierConfig } from "@/lib/scan-tiers";
import { buildReportPdf } from "@/lib/report";
import { proxyDownloadScanReport, tierToReportTier } from "@/lib/backend/client";

export const runtime = "nodejs";

/**
 * Formats we allow to be proxied from the backend, each with the Content-Type we
 * set OURSELVES. The backend's own `Content-Type`/`Content-Disposition` headers
 * are never passed through, so a backend-rendered HTML (or any other) artifact
 * can't dictate how the browser treats the response.
 */
const REPORT_FORMATS: Record<string, { mime: string; ext: string }> = {
  pdf: { mime: "application/pdf", ext: "pdf" },
  json: { mime: "application/json", ext: "json" },
  xml: { mime: "application/xml", ext: "xml" },
  html: { mime: "text/html", ext: "html" },
  md: { mime: "text/markdown", ext: "md" },
};

/** The three Ragnarøk documents; pdf/html require one (the backend 400s otherwise). */
const REPORT_DOCUMENTS = new Set(["fix_actions", "executive_summary", "full_report"]);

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
    const requested = (req.nextUrl.searchParams.get("format") || "pdf").trim().toLowerCase();
    const fmt = REPORT_FORMATS[requested] ? requested : "pdf";
    const spec = REPORT_FORMATS[fmt];
    // pdf/html need a document; honour the requested one, else default to the
    // full report so the generic "Download report" control always resolves to a
    // real document instead of 400-ing and silently falling back to the legacy
    // in-process PDF (FE-DL-01 / REAL-VAL-29).
    const requestedDoc = (req.nextUrl.searchParams.get("document") || "").trim().toLowerCase();
    const needsDocument = fmt === "pdf" || fmt === "html";
    const document = needsDocument
      ? REPORT_DOCUMENTS.has(requestedDoc)
        ? requestedDoc
        : "full_report"
      : undefined;
    const proxied = await proxyDownloadScanReport(scan.backendScanId, {
      format: fmt,
      tier: tierToReportTier(scan.tier),
      document,
    });
    if (proxied.ok) {
      const dlName = `ragnarok-${safeTarget}-${tier.slug}.${spec.ext}`;
      // Content-Type/Disposition are set server-side (ignoring the backend's own
      // headers) and the response is forced to download with nosniff, so a
      // backend-rendered artifact can never be sniffed into executing inline.
      return new NextResponse(Buffer.from(proxied.body), {
        headers: {
          "Content-Type": spec.mime,
          "Content-Disposition": `attachment; filename="${dlName}"`,
          "X-Content-Type-Options": "nosniff",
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
