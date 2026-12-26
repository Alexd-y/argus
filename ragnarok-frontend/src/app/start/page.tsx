import type { Metadata } from "next";
import { PageShell } from "@/components/PageShell";
import { ScanStartForm } from "@/components/ScanStartForm";
import { SCAN_TIERS, type ScanTier } from "@/lib/scan-tiers";
import { pageMetadata } from "@/lib/seo";
import { isEmailDeliveryEnabled } from "@/lib/email";

export const metadata: Metadata = pageMetadata({
  title: "Start a scan | Ragnarøk",
  description:
    "Start an automated external security scan of a domain you own. Prove ownership with DNS or a file, see results on the scan page, and pay only if you unlock a deeper report.",
  path: "/start",
});

function parseTier(value: string | string[] | undefined): ScanTier | undefined {
  return SCAN_TIERS.find((t) => t.id === value)?.id;
}

/** Hostnames cap at 253 characters; allow a little room for a pasted scheme and path. */
function parseTarget(value: string | string[] | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed && trimmed.length <= 300 ? trimmed : undefined;
}

export default async function StartPage({
  searchParams,
}: {
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>;
}) {
  const { tier, target } = await searchParams;

  return (
    <PageShell mainClassName="items-center py-8 sm:py-12">
      <div className="mx-auto w-full max-w-xl">
        <ScanStartForm
          initialTier={parseTier(tier)}
          initialTarget={parseTarget(target)}
          emailEnabled={isEmailDeliveryEnabled()}
        />
      </div>
    </PageShell>
  );
}
