import { NextRequest, NextResponse } from "next/server";
import { getScan, toScanResponse } from "@/lib/scans";
import {
  isBackendProxyEnabled,
  mapBackendFindingsToResults,
  mapBackendScanToScanData,
  proxyGetReportByTarget,
  proxyGetScanFindings,
  proxyGetScanStatus,
  type BackendProxyError,
} from "@/lib/backendClient";
import {
  DOWNLOAD_COOKIE_NAME,
  DOWNLOAD_TOKEN_TTL_SECONDS,
  signScanDownloadToken,
} from "@/lib/downloadToken";

/**
 * Grant this browser a signed, scan-scoped, short-lived report-download
 * capability (see {@link signScanDownloadToken}). The `/report` and
 * `/report/bundle.zip` routes require it, so a bare scan UUID (from a log,
 * Referer, history or an old screenshot) is no longer a standalone download
 * capability. Path-scoped to this scan so it is only sent on its own downloads.
 */
/** True when the client is actually on HTTPS (direct, or via a TLS-terminating
 * proxy that sets X-Forwarded-Proto). Used to decide the cookie's Secure flag. */
function requestIsHttps(req: NextRequest): boolean {
  const xfp = req.headers.get("x-forwarded-proto");
  if (xfp) return xfp.split(",")[0].trim().toLowerCase() === "https";
  try {
    return new URL(req.url).protocol === "https:";
  } catch {
    return false;
  }
}

function attachDownloadCookie(req: NextRequest, res: NextResponse, scanId: string): void {
  const token = signScanDownloadToken(scanId);
  if (!token) return;
  res.cookies.set({
    name: DOWNLOAD_COOKIE_NAME,
    value: token,
    httpOnly: true,
    sameSite: "lax",
    // Secure ONLY when the client is on HTTPS (Vercel / nginx TLS). A plain-HTTP
    // surface (e.g. the :5000 container) must NOT get a Secure cookie — the
    // browser would refuse to send it back over HTTP and every download would 401.
    secure: requestIsHttps(req),
    path: `/api/scans/${scanId}`,
    maxAge: DOWNLOAD_TOKEN_TTL_SECONDS,
  });
}

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;

  // Opt-in real backend status passthrough (ARGUS_USE_BACKEND).
  if (isBackendProxyEnabled()) {
    try {
      const tenantId = req.headers.get("x-tenant-id") ?? undefined;
      const status = await proxyGetScanStatus(id, { tenantId });
      // Adapt the backend ScanDetailResponse to the frontend ScanData shape the
      // scan page renders (status enum, tier, stageIndex, …). Without this the
      // page receives an unmatched status and renders a blank body.
      const scanData = mapBackendScanToScanData(status);

      // On completion, fetch the real findings + report summary and populate
      // `results` — otherwise ScanSuccess renders `null` (the blank/black screen
      // at the end of a scan). Both fetches are best-effort (never throw).
      if (scanData.status === "complete") {
        const [findingsFetch, report] = await Promise.all([
          proxyGetScanFindings(id, { tenantId }),
          proxyGetReportByTarget(scanData.target, { tenantId }),
        ]);
        // Propagate a findings-fetch failure as dataStatus="error" so the page
        // never renders a failed load as a clean "0 findings" scan.
        scanData.results = mapBackendFindingsToResults(
          findingsFetch.findings,
          scanData.tier,
          report,
          { fetchError: !findingsFetch.ok }
        );
      }

      const res = NextResponse.json(scanData);
      attachDownloadCookie(req, res, id);
      return res;
    } catch (e) {
      const err = e as BackendProxyError;
      return NextResponse.json(
        { error: err.error, code: err.code },
        { status: err.status || 502 }
      );
    }
  }

  const scan = getScan(id);
  if (!scan) {
    return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  }

  return NextResponse.json(toScanResponse(scan));
}
