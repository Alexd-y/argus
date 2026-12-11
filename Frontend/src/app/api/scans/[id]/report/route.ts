import { NextRequest, NextResponse } from "next/server";
import { getScan, isScanUnlocked } from "@/lib/scans";
import { getTierConfig } from "@/lib/scan-tiers";
import { buildReportPdf } from "@/lib/report";
import { isBackendProxyEnabled, proxyDownloadScanReport } from "@/lib/backendClient";
import { DOWNLOAD_COOKIE_NAME, verifyScanDownloadToken } from "@/lib/downloadToken";

export const runtime = "nodejs";

/** 401 when the request lacks a valid, unexpired, scan-scoped download token. */
function downloadUnauthorized(): NextResponse {
  return NextResponse.json(
    {
      error:
        "This download link has expired or is invalid. Reopen the report page and try the download again.",
      code: "download_unauthorized",
    },
    { status: 401 }
  );
}

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;

  // Real backend path: stream the server-rendered artifact from ARGUS. The
  // in-memory getScan() store below only holds mock demo scans, so for a real
  // backend scan it returns null and the request 404s with a JSON body — which
  // the browser saves as "report.json" ("file not available"). Proxy the actual
  // PDF instead (the backend handles auth, tier fallback and on-demand regen).
  if (isBackendProxyEnabled()) {
    // Authorization (security review — IDOR): require the signed, scan-scoped
    // download token the results page grants. A bare UUID no longer downloads a
    // report. The backend still enforces tenant isolation + the tier gate.
    if (!verifyScanDownloadToken(req.cookies.get(DOWNLOAD_COOKIE_NAME)?.value, id)) {
      return downloadUnauthorized();
    }
    const { searchParams } = new URL(req.url);
    // F0.2 (REAL-PIPE-09) — whitelist the customer formats and never forward the
    // deprecated `schema` bypass or the internal operator formats
    // (valhalla_sections.csv, valhalla_llm_*, verification_kit). The backend serves
    // only the Ragnarøk suite and re-enforces the tier gate.
    const CUSTOMER_FORMATS = new Set(["pdf", "html", "json", "md", "csv"]);
    const format = (searchParams.get("format") || "pdf").toLowerCase();
    if (!CUSTOMER_FORMATS.has(format)) {
      return NextResponse.json(
        { error: "Unsupported report format.", code: "invalid_format" },
        { status: 400 }
      );
    }
    const tier = searchParams.get("tier") || "midgard";
    const document = searchParams.get("document") || undefined;
    const result = await proxyDownloadScanReport(id, { format, tier, document });
    if (result.ok) {
      const docSuffix = document ? `-${document}` : "";
      return new NextResponse(Buffer.from(result.body), {
        headers: {
          "Content-Type": result.contentType,
          "Content-Disposition":
            result.contentDisposition ??
            `attachment; filename="argus-report-${id}${docSuffix}.${format}"`,
        },
      });
    }
    return NextResponse.json(
      { error: result.error, code: result.code },
      { status: result.status }
    );
  }

  // Demo/offline fallback: build the PDF from the in-memory mock scan.
  const scan = getScan(id);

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
  const body = buildReportPdf(scan);
  const safeTarget = scan.target.replace(/[^a-zA-Z0-9.-]/g, "_");
  const filename = `ragnarok-${safeTarget}-${tier.slug}.pdf`;

  return new NextResponse(Buffer.from(body), {
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}
