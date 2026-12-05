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
/**
 * Whether the download-token cookie is marked Secure.
 *
 * Default: Secure in production (so the real HTTPS deployment is never
 * downgraded). This is NOT derived from any client-controllable header like
 * X-Forwarded-Proto — a client could otherwise send `X-Forwarded-Proto: http`
 * to strip Secure. A deployment that is deliberately served over plain HTTP
 * (the :5000 container on the box) opts out explicitly with the server-side
 * `ALLOW_INSECURE_DOWNLOAD_COOKIE` env flag; otherwise a browser would refuse to
 * send the Secure cookie back over HTTP and every download would 401.
 */
function downloadCookieIsSecure(): boolean {
  const optOut = (process.env.ALLOW_INSECURE_DOWNLOAD_COOKIE || "").trim().toLowerCase();
  if (optOut === "1" || optOut === "true" || optOut === "yes" || optOut === "on") {
    return false;
  }
  return process.env.NODE_ENV === "production";
}

function attachDownloadCookie(res: NextResponse, scanId: string): void {
  const token = signScanDownloadToken(scanId);
  if (!token) return;
  res.cookies.set({
    name: DOWNLOAD_COOKIE_NAME,
    value: token,
    httpOnly: true,
    sameSite: "lax",
    secure: downloadCookieIsSecure(),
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
      attachDownloadCookie(res, id);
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
