import { NextRequest, NextResponse } from "next/server";
import { isBackendProxyEnabled, proxyDownloadScanBundle } from "@/lib/backendClient";
import { DOWNLOAD_COOKIE_NAME, verifyScanDownloadToken } from "@/lib/downloadToken";

export const runtime = "nodejs";

/**
 * Scan report bundle (§5.1): proxy the nine-file Ragnarøk ZIP from the backend.
 * The backend resolves the scan's own tier and enforces the customer tier gate.
 */
export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;

  if (!isBackendProxyEnabled()) {
    return NextResponse.json(
      { error: "The downloadable bundle is only available for live scans." },
      { status: 404 }
    );
  }

  // Authorization (security review — IDOR): require the signed, scan-scoped
  // download token the results page grants, so a bare scan UUID (log / Referer /
  // history) cannot pull the nine-file bundle. The backend still enforces tenant
  // isolation + the tier gate on top of this.
  if (!verifyScanDownloadToken(req.cookies.get(DOWNLOAD_COOKIE_NAME)?.value, id)) {
    return NextResponse.json(
      {
        error:
          "This download link has expired or is invalid. Reopen the report page and try the download again.",
        code: "download_unauthorized",
      },
      { status: 401 }
    );
  }

  const result = await proxyDownloadScanBundle(id);
  if (result.ok) {
    return new NextResponse(Buffer.from(result.body), {
      headers: {
        "Content-Type": result.contentType,
        "Content-Disposition":
          result.contentDisposition ??
          `attachment; filename="argus-report-${id}.zip"`,
      },
    });
  }
  return NextResponse.json(
    { error: result.error, code: result.code },
    { status: result.status }
  );
}
