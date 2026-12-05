"use client";

import type { ScanTier } from "@/lib/scan-tiers";
import { getTierConfig } from "@/lib/scan-tiers";
import {
  REPORT_DOCUMENT_CARDS,
  getScanBundleUrl,
  getScanDataExportUrl,
  getScanDocumentDownloadUrl,
} from "@/lib/reports";

interface ReportDownloadsProps {
  scanId: string;
  tier: ScanTier;
}

const DATA_EXPORTS: readonly { format: "json" | "md" | "csv"; label: string }[] = [
  { format: "json", label: "JSON" },
  { format: "md", label: "Markdown" },
  { format: "csv", label: "CSV" },
];

/**
 * Ragnarøk report suite (§5.1): the scan's own tier delivered as three document
 * cards (Fix Actions · Executive Summary · Full Report) with PDF + HTML each,
 * plus a flat data-exports row (JSON · Markdown · CSV · ZIP of all nine files).
 */
export function ReportDownloads({ scanId, tier }: ReportDownloadsProps) {
  const tierName = getTierConfig(tier).name;

  return (
    <section
      aria-label="Report downloads"
      className="mx-auto w-full max-w-3xl border border-neutral-800 bg-neutral-900 rounded"
    >
      <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-3">
        <span className="text-white">Download your report</span>
        <span className="text-[10px] uppercase tracking-wider text-[#A655F7]">{tierName}</span>
      </div>

      <div className="grid gap-3 p-4 sm:grid-cols-3">
        {REPORT_DOCUMENT_CARDS.map((doc) => (
          <div
            key={doc.id}
            className="flex flex-col justify-between border border-neutral-800 bg-neutral-950 rounded p-3"
          >
            <div>
              <p className="text-white text-sm mb-1">{doc.title}</p>
              <p className="text-[11px] leading-relaxed text-neutral-500">{doc.description}</p>
            </div>
            <div className="mt-3 flex gap-2">
              <a
                href={getScanDocumentDownloadUrl(scanId, { document: doc.id, format: "pdf", tier })}
                download
                className="flex-1 border border-neutral-700 bg-neutral-900 px-2 py-1.5 text-center text-xs text-white hover:border-[#A655F7]/50 hover:bg-neutral-800 rounded-sm"
              >
                PDF
              </a>
              <a
                href={getScanDocumentDownloadUrl(scanId, { document: doc.id, format: "html", tier })}
                download
                className="flex-1 border border-neutral-700 bg-neutral-900 px-2 py-1.5 text-center text-xs text-white hover:border-[#A655F7]/50 hover:bg-neutral-800 rounded-sm"
              >
                HTML
              </a>
            </div>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2 border-t border-neutral-800 px-4 py-3">
        <span className="text-[11px] text-neutral-500 mr-1">Data exports:</span>
        {DATA_EXPORTS.map((exp) => (
          <a
            key={exp.format}
            href={getScanDataExportUrl(scanId, { format: exp.format, tier })}
            download
            className="border border-neutral-800 bg-neutral-950 px-3 py-1 text-[11px] text-neutral-300 hover:border-[#A655F7]/50 hover:text-white rounded-sm"
          >
            {exp.label}
          </a>
        ))}
        <a
          href={getScanBundleUrl(scanId)}
          download
          className="border border-[#A655F7]/40 bg-[#A655F7]/10 px-3 py-1 text-[11px] text-[#A655F7] hover:bg-[#A655F7]/20 rounded-sm"
        >
          ZIP (all 9 files)
        </a>
      </div>
    </section>
  );
}
