import { Suspense } from "react";
import type { ScanData } from "@/lib/scan-types";
import { getScan, toScanResponse } from "@/lib/scans";
import { SITE_URL } from "@/lib/landing-content";
import { ScanReport } from "./ScanReport";

export default async function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const scan = await getScan(id);
  const initialScan: ScanData | null = scan ? await toScanResponse(scan) : null;
  const baseUrl = process.env.NEXT_PUBLIC_BASE_URL || SITE_URL;

  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-neutral-950 text-neutral-400">
          Loading...
        </div>
      }
    >
      <ScanReport id={id} scanUrl={`${baseUrl}/scan/${id}`} initialScan={initialScan} />
    </Suspense>
  );
}
