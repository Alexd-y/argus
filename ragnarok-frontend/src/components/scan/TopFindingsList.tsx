import type { Finding } from "@/lib/scan-results";
import { severityOfFinding, type SeverityKey } from "@/lib/scan-summary";

const SEVERITY_BAR: Record<SeverityKey, string> = {
  critical: "bg-red-500",
  high: "bg-orange-400",
  medium: "bg-amber-400",
  low: "bg-blue-400",
  info: "bg-neutral-400",
};

const SEVERITY_TEXT: Record<SeverityKey, string> = {
  critical: "text-red-400",
  high: "text-orange-400",
  medium: "text-amber-400",
  low: "text-blue-400",
  info: "text-neutral-400",
};

const SEVERITY_LABEL: Record<SeverityKey, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

interface TopFindingsListProps {
  findings: Finding[];
  anchor: string;
}

export function TopFindingsList({ findings, anchor }: TopFindingsListProps) {
  if (findings.length === 0) {
    return <p className="text-xs text-neutral-500">No open findings on this target.</p>;
  }

  return (
    <div className="space-y-2.5">
      <ul className="space-y-px bg-neutral-800">
        {findings.map((finding) => {
          const severity = severityOfFinding(finding);
          return (
            <li key={finding.id} className="flex gap-2.5 bg-neutral-900 py-2 pl-0 pr-1">
              <span
                className={`w-0.5 flex-shrink-0 self-stretch rounded-full ${SEVERITY_BAR[severity]}`}
                aria-hidden="true"
              />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-xs text-white">{finding.name}</span>
                <span className="mt-0.5 flex items-center gap-1.5 text-[10px]">
                  <span className={`uppercase tracking-wider ${SEVERITY_TEXT[severity]}`}>
                    {SEVERITY_LABEL[severity]}
                  </span>
                  <span className="text-neutral-600">·</span>
                  <span className="truncate text-neutral-500">{finding.group}</span>
                </span>
              </span>
            </li>
          );
        })}
      </ul>
      <a
        href={`#${anchor}`}
        className="inline-flex items-center gap-1.5 text-[11px] text-brand-text hover:text-[#b875f8]"
      >
        View all findings
        <span aria-hidden="true">→</span>
      </a>
    </div>
  );
}
