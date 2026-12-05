import { NextRequest, NextResponse } from "next/server";
import { isBackendProxyEnabled, proxyDownloadScanBundle } from "@/lib/backendClient";

export const runtime = "nodejs";

/**
 * Scan report bundle (§5.1): proxy the nine-file Ragnarøk ZIP from the backend.
 * The backend resolves the scan's own tier and enforces the customer tier gate.
 */
export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;

  if (!isBackendProxyEnabled()) {
    return NextResponse.json(
      { error: "The downloadable bundle is only available for live scans." },
      { status: 404 }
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
