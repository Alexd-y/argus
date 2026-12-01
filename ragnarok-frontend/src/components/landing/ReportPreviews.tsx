"use client";

import type { ReactNode } from "react";
import { SpotlightCard } from "@/components/ui/SpotlightCard";
import { FindingDossier } from "@/components/scan/FindingDossier";
import { SeverityDonut } from "@/components/scan/SeverityDonut";
import { SAMPLE_SCAN_BEFORE } from "@/components/sample/sample-scans";
import { openFindingCount, severityBreakdown, topPriorityFindings } from "@/lib/scan-summary";
import { cn } from "@/lib/utils";

const results = SAMPLE_SCAN_BEFORE.results!;
const target = SAMPLE_SCAN_BEFORE.target;
const featured = topPriorityFindings(results.findings, 1)[0];
const subdomains = (results.subdomains ?? []).slice(0, 6);
const leaks = (results.leaks ?? []).slice(0, 4);
const tlsAndHeaderFindings = results.findings
  .filter((f) => f.status !== "pass" && /\b(tls|ssl|starttls|certificate|cipher|hsts|header)s?\b/i.test(f.name))
  .slice(0, 4);
const openPorts = [...new Set(results.findings.flatMap((f) => (f.probe ? [f.probe.port] : [])))]
  .sort((a, b) => a - b)
  .slice(0, 8);

const PRIORITY_DOT: Record<string, string> = {
  critical: "bg-red-500",
  important: "bg-orange-400",
  medium: "bg-amber-400",
  optional: "bg-neutral-500",
};

/** A card whose top half is a non-interactive excerpt of the real report UI, described by the text below it. */
function PreviewCard({
  title,
  body,
  className,
  previewClassName,
  children,
}: {
  title: string;
  body: string;
  className?: string;
  previewClassName?: string;
  children: ReactNode;
}) {
  return (
    <SpotlightCard className={cn("flex flex-col", className)}>
      <div
        inert
        aria-hidden
        className={cn(
          "relative h-72 overflow-hidden border-b border-neutral-800 bg-neutral-950 p-4 select-none",
          "[mask-image:linear-gradient(to_bottom,black_75%,transparent)]",
          previewClassName
        )}
      >
        {children}
      </div>
      <div className="p-5 sm:p-6">
        <h3 className="font-sans text-lg sm:text-xl text-white mb-2">{title}</h3>
        <p className="text-xs sm:text-sm text-neutral-400 leading-relaxed">{body}</p>
      </div>
    </SpotlightCard>
  );
}

export function ReportPreviews() {
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      <PreviewCard
        className="lg:col-span-2"
        title="Findings with evidence and a fix"
        body="Each issue comes with what was found, the scanner output that proves it, and how to fix it."
      >
        {featured && (
          <FindingDossier finding={featured} open locked={false} tier="premium" onToggle={() => {}} />
        )}
      </PreviewCard>

      <PreviewCard
        title="Severity overview"
        body={`${openFindingCount(results)} open findings on the demo domain, grouped by severity.`}
        previewClassName="px-6 py-5"
      >
        <div className="h-full">
          <SeverityDonut slices={severityBreakdown(results)} total={openFindingCount(results)} />
        </div>
      </PreviewCard>

      <PreviewCard
        title="Subdomain inventory"
        body="Hosts under your domain, found and scanned with the same checks."
      >
        <ul className="divide-y divide-neutral-800 rounded-sm border border-neutral-800 bg-neutral-900">
          {subdomains.map((host) => (
            <li key={host} className="flex items-center justify-between gap-3 px-3 py-2.5 text-[11px]">
              <span className="truncate text-neutral-200">{host}</span>
              <span className="shrink-0 text-[10px] uppercase tracking-wider text-emerald-400">Scanned</span>
            </li>
          ))}
        </ul>
      </PreviewCard>

      <PreviewCard
        title="Credential exposure"
        body={`Accounts tied to ${target} that appear in breach dumps, with the source and how the password was stored.`}
      >
        <ul className="space-y-2">
          {leaks.map((leak) => (
            <li key={leak.id} className="rounded-sm border border-neutral-800 bg-neutral-900 px-3 py-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate text-[11px] text-white">{leak.identity}</span>
                <span
                  className={cn(
                    "shrink-0 rounded-sm border px-1.5 py-0.5 text-[9px] uppercase tracking-wider",
                    leak.secretKind === "plaintext"
                      ? "border-red-500/40 bg-red-500/10 text-red-300"
                      : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  )}
                >
                  {leak.secretKind === "plaintext" ? "Plaintext" : "Hashed"}
                </span>
              </div>
              <div className="mt-1 truncate text-[10px] text-neutral-400">{leak.source}</div>
            </li>
          ))}
        </ul>
      </PreviewCard>

      <PreviewCard
        title="TLS, headers and services"
        body="Certificate and protocol problems, missing security headers, and the software your servers reveal."
      >
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[10px] uppercase tracking-wider text-neutral-400">Open ports</span>
          {openPorts.map((port) => (
            <span
              key={port}
              className="rounded-full border border-neutral-700 bg-neutral-900 px-2 py-0.5 text-[10px] text-brand-text"
            >
              {port}
            </span>
          ))}
        </div>
        <ul className="space-y-2">
          {tlsAndHeaderFindings.map((finding) => (
            <li
              key={finding.id}
              className="flex items-start gap-2 rounded-sm border border-neutral-800 bg-neutral-900 px-3 py-2.5"
            >
              <span className={cn("mt-1 h-1.5 w-1.5 shrink-0 rounded-full", PRIORITY_DOT[finding.priority])} />
              <span className="text-[11px] leading-snug text-neutral-200">{finding.name}</span>
            </li>
          ))}
        </ul>
      </PreviewCard>
    </div>
  );
}
