import type { Metadata } from "next";
import { PageShell } from "@/components/PageShell";
import { SampleReport } from "@/components/sample/SampleReport";
import { getTierConfig } from "@/lib/scan-tiers";
import { pageMetadata } from "@/lib/seo";

export const metadata: Metadata = pageMetadata({
  title: "Sample report | Ragnarøk",
  description:
    "See a complete Full Surface report before you subscribe: subdomain inventory, every finding with evidence, scanner output, step-by-step fixes, and credential-exposure findings.",
  path: "/sample",
});

export default function SamplePage() {
  return (
    <PageShell>
      <div className="mb-5 sm:mb-6 border border-[#A655F7]/50 bg-[#A655F7]/[0.08] rounded-sm px-4 py-4 sm:px-5">
        <div className="flex flex-wrap items-center gap-2 mb-1.5">
          <span className="text-[10px] uppercase tracking-wider bg-brand-fill text-white px-2 py-0.5 rounded-sm">
            Sample
          </span>
          <p className="text-sm text-white">
            This is what a {getTierConfig("premium").name} report looks like
          </p>
        </div>
        <p className="text-xs text-neutral-300 leading-relaxed">
          A complete report for the demo domain <span className="text-[#E3CAFE]">heimdall.demo</span>:
          subdomain inventory, every finding with evidence, scanner output, step-by-step
          fixes, and credential-exposure findings. The numbers here are illustrative — scan your own domain to
          get yours, free, before you decide anything. Use <span className="text-[#E3CAFE]">Retest</span>{" "}
          below to see how changes since your last scan are surfaced.
        </p>
      </div>
      <SampleReport />
    </PageShell>
  );
}
